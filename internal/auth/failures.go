package auth

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Failed-login limit. Constants for now, not configuration.
const (
	// failWindow is the window; it starts at the address's first failure.
	failWindow = time.Minute
	// maxTrackedAddrs bounds the table. Expired entries are dropped to make
	// room; when it is still full an unknown address is not tracked (so it is
	// not limited) rather than the table growing.
	maxTrackedAddrs = 4096
	// warnEvery is the least time between two log lines about failed logins.
	warnEvery = 30 * time.Second
)

type failEntry struct {
	count int
	start time.Time
}

// failureLimiter counts wrong credentials per client address. Only failures
// count: a correct credential neither adds to nor clears an address's count.
type failureLimiter struct {
	mu    sync.Mutex
	m     map[string]*failEntry
	now   func() time.Time
	limit int // wrong credentials per window before an address is blocked; 0: never block, track nothing
}

func newFailureLimiter(now func() time.Time, limit int) *failureLimiter {
	return &failureLimiter{m: make(map[string]*failEntry), now: now, limit: limit}
}

// blocked reports whether addr has used up its failures in the current window
// and for how much longer.
func (l *failureLimiter) blocked(addr string) (time.Duration, bool) {
	if l.limit <= 0 {
		return 0, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[addr]
	if e == nil {
		return 0, false
	}
	if left := failWindow - l.now().Sub(e.start); left > 0 && e.count >= l.limit {
		return left, true
	}
	return 0, false
}

// fail records one wrong credential from addr.
func (l *failureLimiter) fail(addr string) {
	if l.limit <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if e := l.m[addr]; e != nil {
		if now.Sub(e.start) >= failWindow {
			e.count, e.start = 1, now
			return
		}
		e.count++
		return
	}
	if len(l.m) >= maxTrackedAddrs {
		for a, e := range l.m {
			if now.Sub(e.start) >= failWindow {
				delete(l.m, a)
			}
		}
		if len(l.m) >= maxTrackedAddrs {
			return
		}
	}
	l.m[addr] = &failEntry{count: 1, start: now}
}

func (l *failureLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

// warnLimiter lets one log line through per warnEvery and counts the rest.
type warnLimiter struct {
	mu         sync.Mutex
	now        func() time.Time
	last       time.Time
	suppressed int
}

func newWarnLimiter(now func() time.Time) *warnLimiter { return &warnLimiter{now: now} }

func (w *warnLimiter) allow() (ok bool, suppressed int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t := w.now(); w.last.IsZero() || t.Sub(w.last) >= warnEvery {
		w.last = t
		s := w.suppressed
		w.suppressed = 0
		return true, s
	}
	w.suppressed++
	return false, 0
}

// FailureEvent describes a refused credential: a wrong one (Blocked false,
// answered 401) or any credential from an address over the limit (Blocked
// true, answered 429). It never carries the credential.
type FailureEvent struct {
	Request *http.Request
	IP      string
	Blocked bool
	// Reason is set for a refusal that is not a wrong credential (a valid
	// token that names no client); "" means a wrong credential.
	Reason string
}

// Option adjusts Middleware.
type Option func(*options)

type options struct {
	clientIP func(*http.Request) string
	onFail   func(FailureEvent)
}

// WithClientIP sets how the client address is found for the failed-login
// limit. The default is the direct peer address; pass a resolver that honours
// the trusted-proxy setting to count by the forwarded address.
func WithClientIP(f func(*http.Request) string) Option { return func(o *options) { o.clientIP = f } }

// WithFailureHook sets a function called for every refused credential (for
// the audit log).
func WithFailureHook(f func(FailureEvent)) Option { return func(o *options) { o.onFail = f } }

func peerIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// guard is the failed-login limit of one Middleware.
type guard struct {
	l      *failureLimiter
	warn   *warnLimiter
	ip     func(*http.Request) string
	onFail func(FailureEvent)
}

// refuse answers 429 and returns true when the address of r is over the limit.
// It runs before the credential is compared, so a guess from a blocked address
// is never checked, correct or not.
func (g *guard) refuse(w http.ResponseWriter, r *http.Request) bool {
	ip := g.ip(r)
	left, blocked := g.l.blocked(limiterKey(ip))
	if !blocked {
		return false
	}
	secs := int(left.Round(time.Second) / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	g.event(r, ip, true, "")
	return true
}

// failed records a wrong credential.
func (g *guard) failed(r *http.Request) {
	ip := g.ip(r)
	g.l.fail(limiterKey(ip))
	g.event(r, ip, false, "")
}

// noIdentity reports a valid token that names no client, which is refused
// (auth.RequireIdentity). It is audited and logged but is not a wrong
// credential, so it does not count toward a lockout.
func (g *guard) noIdentity(r *http.Request) {
	g.event(r, g.ip(r), false, "token has no usable identity claim")
}

// limiterKey is what failures are counted under: an IPv4 address as it is
// (IPv4-mapped IPv6 addresses unmapped), an IPv6 address by its /64, since
// one subscriber normally holds a whole /64 and could otherwise rotate
// through 2^64 addresses. Anything that is not an address is used as is.
func limiterKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a.WithZone(""), 64).Masked().String()
}

func (g *guard) event(r *http.Request, ip string, blocked bool, reason string) {
	if g.onFail != nil {
		g.onFail(FailureEvent{Request: r, IP: ip, Blocked: blocked, Reason: reason})
	}
	if ok, n := g.warn.allow(); ok {
		attrs := []any{"client_ip", ip, "blocked", blocked, "since_last_warning", n + 1}
		if g.l.limit > 0 {
			attrs = append(attrs, "lockout_limit", g.l.limit, "window", failWindow.String())
		}
		slog.Warn("failed logins", attrs...)
	}
}
