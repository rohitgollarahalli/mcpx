package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// testLimit is the lockout limit the tests turn on.
const testLimit = 10

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func TestFailureLimiter_BlocksAfterLimitUntilWindowEnds(t *testing.T) {
	c := newClock()
	l := newFailureLimiter(c.now, testLimit)
	for i := 0; i < testLimit; i++ {
		if _, blocked := l.blocked("1.2.3.4"); blocked {
			t.Fatalf("blocked after %d failures", i)
		}
		l.fail("1.2.3.4")
	}
	retry, blocked := l.blocked("1.2.3.4")
	if !blocked || retry <= 0 || retry > failWindow {
		t.Fatalf("after %d failures: blocked=%v retry=%v", testLimit, blocked, retry)
	}
	if _, blocked := l.blocked("5.6.7.8"); blocked {
		t.Error("another address is blocked")
	}
	c.add(failWindow - time.Second)
	if _, blocked := l.blocked("1.2.3.4"); !blocked {
		t.Error("unblocked before the window ended")
	}
	c.add(2 * time.Second)
	if _, blocked := l.blocked("1.2.3.4"); blocked {
		t.Error("still blocked after the window")
	}
	l.fail("1.2.3.4") // a new window starts at one
	for i := 0; i < testLimit-2; i++ {
		l.fail("1.2.3.4")
	}
	if _, blocked := l.blocked("1.2.3.4"); blocked {
		t.Error("blocked before the limit of the new window")
	}
	l.fail("1.2.3.4")
	if _, blocked := l.blocked("1.2.3.4"); !blocked {
		t.Error("the new window never reaches the limit")
	}
}

func TestFailureLimiter_BoundedMemoryAndExpiry(t *testing.T) {
	c := newClock()
	l := newFailureLimiter(c.now, testLimit)
	for i := 0; i < maxTrackedAddrs+500; i++ {
		l.fail(fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255))
	}
	if n := l.size(); n > maxTrackedAddrs {
		t.Fatalf("tracking %d addresses, cap %d", n, maxTrackedAddrs)
	}
	c.add(failWindow + time.Second)
	l.fail("9.9.9.9") // expired entries are swept to make room
	if n := l.size(); n != 1 {
		t.Errorf("after expiry %d entries, want 1", n)
	}
}

func TestFailureLimiter_Concurrent(t *testing.T) {
	l := newFailureLimiter(time.Now, testLimit)
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				a := fmt.Sprintf("a%d", (g+i)%50)
				l.blocked(a)
				l.fail(a)
			}
		}(g)
	}
	wg.Wait()
}

func bearerCfg() config.AuthConfig {
	return config.AuthConfig{Enabled: true, Type: "bearer", MaxFailedAttemptsPerMinute: testLimit, Clients: []config.ClientCredential{{Name: "alice", Token: "correct-horse-battery"}}}
}

func req(token, remote string, hdr map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/mcp/s/", strings.NewReader("{}"))
	r.RemoteAddr = remote
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func serveStatus(h http.Handler, r *http.Request) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, rec.Header().Get("Retry-After")
}

// After testLimit wrong credentials from one address, further requests from it
// get 429 with Retry-After before the credential is compared, even a correct
// one; other addresses are unaffected; a correct credential before the limit is
// never counted.
func TestMiddleware_FailedLoginLimit(t *testing.T) {
	var events []FailureEvent
	var mu sync.Mutex
	h := Middleware(bearerCfg(), WithFailureHook(func(e FailureEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ok := func() int { c, _ := serveStatus(h, req("correct-horse-battery", "1.1.1.1:5000", nil)); return c }
	for i := 0; i < 50; i++ { // valid requests never count
		if ok() != 200 {
			t.Fatal("valid token refused")
		}
	}
	for i := 0; i < testLimit; i++ {
		if c, _ := serveStatus(h, req(fmt.Sprintf("wrong-%d", i), "1.1.1.1:5001", nil)); c != 401 {
			t.Fatalf("failure %d: %d, want 401", i, c)
		}
	}
	c, retry := serveStatus(h, req("wrong-again", "1.1.1.1:5002", nil))
	if c != 429 || retry == "" {
		t.Fatalf("after the limit: %d Retry-After=%q, want 429 with Retry-After", c, retry)
	}
	if ok() != 429 {
		t.Error("a correct token from a blocked address is accepted: the guess would not be throttled")
	}
	if c, _ := serveStatus(h, req("correct-horse-battery", "2.2.2.2:1", nil)); c != 200 {
		t.Errorf("another address = %d, want 200", c)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != testLimit+2 { // 10 failures, then the wrong-again and the blocked valid one
		t.Fatalf("%d hook events, want %d", len(events), testLimit+2)
	}
	for _, e := range events {
		if e.IP != "1.1.1.1" {
			t.Errorf("event ip = %q", e.IP)
		}
	}
	if !events[len(events)-1].Blocked || events[0].Blocked {
		t.Errorf("blocked flags wrong: first=%v last=%v", events[0].Blocked, events[len(events)-1].Blocked)
	}
}

// What counts: a wrong credential, for every auth type that compares one; a
// request with no credential at all does not.
func TestMiddleware_OnlyPresentedWrongCredentialsCount(t *testing.T) {
	api := config.AuthConfig{Enabled: true, Type: "api_key", MaxFailedAttemptsPerMinute: testLimit, Token: "not-a-real-key-for-tests"}
	for name, tc := range map[string]struct {
		cfg   config.AuthConfig
		wrong *http.Request
		none  *http.Request
	}{
		"bearer":  {bearerCfg(), req("wrong", "3.3.3.3:1", nil), req("", "3.3.3.3:1", nil)},
		"api_key": {api, req("", "3.3.3.3:1", map[string]string{"X-API-Key": "wrong"}), req("", "3.3.3.3:1", nil)},
	} {
		h := Middleware(tc.cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		for i := 0; i < 3*testLimit; i++ {
			if c, _ := serveStatus(h, tc.none.Clone(tc.none.Context())); c != 401 {
				t.Fatalf("%s: request without credentials = %d, want 401 always", name, c)
			}
		}
		if c, _ := serveStatus(h, tc.wrong.Clone(tc.wrong.Context())); c != 401 {
			t.Fatalf("%s: a wrong credential after %d requests without one = %d, want 401 (those do not count)", name, 3*testLimit, c)
		}
		for i := 1; i < testLimit; i++ {
			serveStatus(h, tc.wrong.Clone(tc.wrong.Context()))
		}
		if c, _ := serveStatus(h, tc.wrong.Clone(tc.wrong.Context())); c != 429 {
			t.Errorf("%s: after %d wrong credentials: %d, want 429", name, testLimit, c)
		}
		if c, _ := serveStatus(h, tc.none.Clone(tc.none.Context())); c != 401 {
			t.Errorf("%s: no credential from a blocked address = %d, want 401 (nothing is compared)", name, c)
		}
	}
}

// The address is the real peer unless the caller supplies a resolver that
// trusts a header: X-Forwarded-For alone cannot move the count.
func TestMiddleware_PeerAddressNotForwardedHeader(t *testing.T) {
	h := Middleware(bearerCfg())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for i := 0; i < testLimit; i++ {
		serveStatus(h, req("wrong", "4.4.4.4:1", map[string]string{"X-Forwarded-For": fmt.Sprintf("9.9.9.%d", i)}))
	}
	if c, _ := serveStatus(h, req("wrong", "4.4.4.4:2", map[string]string{"X-Forwarded-For": "8.8.8.8"})); c != 429 {
		t.Errorf("spoofed X-Forwarded-For escaped the limit: %d", c)
	}
	// with a resolver (the trusted-proxy setting) the resolved address is used
	h = Middleware(bearerCfg(), WithClientIP(func(r *http.Request) string { return r.Header.Get("X-Forwarded-For") }))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for i := 0; i < testLimit; i++ {
		serveStatus(h, req("wrong", "5.5.5.5:1", map[string]string{"X-Forwarded-For": "7.7.7.7"}))
	}
	if c, _ := serveStatus(h, req("wrong", "5.5.5.5:1", map[string]string{"X-Forwarded-For": "7.7.7.7"})); c != 429 {
		t.Errorf("resolved address not used: %d", c)
	}
	if c, _ := serveStatus(h, req("correct-horse-battery", "5.5.5.5:1", map[string]string{"X-Forwarded-For": "7.7.7.8"})); c != 200 {
		t.Errorf("another resolved address = %d, want 200", c)
	}
}

// The warning is rate limited: a burst of failures logs once.
func TestWarnLimiter(t *testing.T) {
	c := newClock()
	w := newWarnLimiter(c.now)
	var got []int
	for i := 0; i < 100; i++ {
		if ok, suppressed := w.allow(); ok {
			got = append(got, suppressed)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d warnings in a burst", len(got))
	}
	c.add(warnEvery + time.Second)
	if ok, suppressed := w.allow(); !ok || suppressed != 99 {
		t.Errorf("after the pause: ok=%v suppressed=%d, want true 99", ok, suppressed)
	}
}

// oauth: a token that does not validate counts, and a blocked address is
// refused before the JWKS is asked about it.
func TestMiddleware_OAuthFailuresCountAndSkipTheJWKSFetch(t *testing.T) {
	v, fetches := counting(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	h := Middleware(config.AuthConfig{Enabled: true, Type: "oauth", MaxFailedAttemptsPerMinute: testLimit, OAuth: &config.OAuthConfig{Resource: "r", JWKSURI: v.cfg.JWKSURI}})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for i := 0; i < testLimit; i++ {
		if c, _ := serveStatus(h, req(unsignedRS256("k"), "9.9.9.9:1", nil)); c != 401 {
			t.Fatalf("failure %d = %d", i, c)
		}
	}
	before := fetches.Load()
	c, retry := serveStatus(h, req(unsignedRS256("other-kid"), "9.9.9.9:1", nil))
	if c != 429 || retry == "" || fetches.Load() != before {
		t.Errorf("after the limit: %d Retry-After=%q fetches %d->%d, want 429 without a fetch", c, retry, before, fetches.Load())
	}
}

// The numbers the documentation states.
func TestFailureLimitConstantsMatchTheDocs(t *testing.T) {
	if failWindow != time.Minute || maxTrackedAddrs != 4096 || warnEvery != 30*time.Second {
		t.Errorf("window %v, table %d, warning every %v: docs say 1 minute, 4,096, 30 s", failWindow, maxTrackedAddrs, warnEvery)
	}
}

// Off by default: any number of wrong credentials stays 401, none is
// remembered, and every one is still reported to the hook.
func TestMiddleware_LockoutIsOffByDefault(t *testing.T) {
	cfg := bearerCfg()
	cfg.MaxFailedAttemptsPerMinute = 0
	var n int
	h := Middleware(cfg, WithFailureHook(func(e FailureEvent) {
		n++
		if e.Blocked {
			t.Error("blocked event with the lockout off")
		}
	}))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for i := 0; i < 1000; i++ {
		if c, retry := serveStatus(h, req(fmt.Sprintf("wrong-%d", i), "1.1.1.1:1", nil)); c != 401 || retry != "" {
			t.Fatalf("bad token %d = %d Retry-After=%q, want 401", i, c, retry)
		}
	}
	if c, _ := serveStatus(h, req("correct-horse-battery", "1.1.1.1:1", nil)); c != 200 {
		t.Errorf("correct token after 1000 bad ones = %d, want 200", c)
	}
	if n != 1000 {
		t.Errorf("%d failure events, want 1000", n)
	}
	l := newFailureLimiter(time.Now, 0)
	for i := 0; i < 100; i++ {
		l.fail("a")
	}
	if l.size() != 0 {
		t.Error("a limiter that is off tracks addresses")
	}
}

func TestLimiterKey(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.4":              "1.2.3.4",
		"::ffff:1.2.3.4":       "1.2.3.4",
		"2001:db8::1":          "2001:db8::/64",
		"2001:db8::ffff:ffff":  "2001:db8::/64",
		"2001:db8:0:1::1":      "2001:db8:0:1::/64",
		"2001:db8:0:0:1::1":    "2001:db8::/64",
		"fe80::1%eth0":         "fe80::/64",
		"2001:db8:0:0:ffff::1": "2001:db8::/64",
		"not-an-address":       "not-an-address",
		"":                     "",
	} {
		if got := limiterKey(in); got != want {
			t.Errorf("limiterKey(%q) = %q, want %q", in, got, want)
		}
	}
	if limiterKey("2001:db8:0:0::1") == limiterKey("2001:db8:0:1::1") {
		t.Error("two /64s share a key")
	}
}

// A client holding a /64 cannot rotate addresses to escape the limit.
func TestMiddleware_IPv6AddressesOfOneSubnetShareTheLimit(t *testing.T) {
	cfg := bearerCfg()
	cfg.MaxFailedAttemptsPerMinute = 3
	h := Middleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	var limited int
	for i := 1; i <= 50; i++ {
		if c, _ := serveStatus(h, req("wrong", fmt.Sprintf("[2001:db8:0:0:%x::%x]:1000", i, i), nil)); c == 429 {
			limited++
		}
	}
	if limited != 47 {
		t.Errorf("%d of 50 addresses in one /64 were limited, want 47 (the first 3 fail)", limited)
	}
	if c, _ := serveStatus(h, req("wrong", "[2001:db8:0:1::5]:1000", nil)); c != 401 {
		t.Errorf("another /64 = %d, want 401", c)
	}
	if c, _ := serveStatus(h, req("correct-horse-battery", "[2001:db8:0:1::6]:1000", nil)); c != 200 {
		t.Errorf("correct token from another /64 = %d", c)
	}
	// the table stays bounded however many /64s fail
	l := newFailureLimiter(time.Now, 3)
	for i := 0; i < 3*maxTrackedAddrs; i++ {
		l.fail(limiterKey(fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff)))
	}
	if l.size() > maxTrackedAddrs {
		t.Errorf("table holds %d keys", l.size())
	}
}
