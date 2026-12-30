package ratelimit

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// concurrencyChain tests the interaction of rate and in-flight wrappers.
// It does not exercise the production body limit or assembleHandlerWith.
func concurrencyChain(k *Keeper, cfg *config.RateLimitConfig) func(http.Handler) http.Handler {
	var rl *Limiter
	if cfg != nil && cfg.Enabled {
		rl = k.For(*cfg)
	}
	concurrency := k.InFlight(cfg)
	return func(next http.Handler) http.Handler {
		if rl != nil {
			next = rl.PerTool()(next)
		}
		next = concurrency(next)
		if rl != nil {
			next = rl.Global()(next)
		}
		return next
	}
}

func waitInFlight[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("request did not make progress")
		var zero T
		return zero
	}
}

func TestMaxInFlightConcurrentAdmission(t *testing.T) {
	const capacity, requests = 4, 32
	cfg := config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000, MaxInFlight: capacity}
	k := NewKeeper()
	chain := concurrencyChain(k, &cfg)
	entered := make(chan struct{}, requests)
	release := make(chan struct{})
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, requests)
	var wg sync.WaitGroup
	defer func() { close(release); wg.Wait() }()
	h := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
	}))
	for range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(toolCallBody("a"))))
			results <- w
		}()
	}
	close(start)
	for range capacity {
		waitInFlight(t, entered)
	}
	for range requests - capacity {
		w := waitInFlight(t, results)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), `"code":"rate_limited"`) || !strings.Contains(w.Body.String(), `"message":"rate limit exceeded"`) {
			t.Fatalf("want standard rate-limit response, got %d %s", w.Code, w.Body.String())
		}
	}
	if got := k.inFlight.active.Load(); got != capacity {
		t.Fatalf("active count = %d, want %d", got, capacity)
	}
	if got := len(entered); got != 0 {
		t.Fatalf("%d excess requests reached the handler", got)
	}

	// Completing one request makes exactly one slot available.
	release <- struct{}{}
	if w := waitInFlight(t, results); w.Code != http.StatusOK {
		t.Fatalf("admitted request: status %d", w.Code)
	}
	next := httptest.NewRecorder()
	chain(okHandler()).ServeHTTP(next, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(toolCallBody("a"))))
	if next.Code != http.StatusOK || k.inFlight.active.Load() != capacity-1 {
		t.Fatal("completion did not free a slot or released it more than once")
	}
	for range capacity - 1 {
		release <- struct{}{}
		waitInFlight(t, results)
	}
	if got := k.inFlight.active.Load(); got != 0 {
		t.Fatalf("%d slots still held after completion", got)
	}
}

// Keep every successful acquisition held until all contenders report. That
// makes excess admissions observable without depending on counter sampling.
func TestInFlightTryAcquireContention(t *testing.T) {
	previous := runtime.GOMAXPROCS(0)
	if previous < 2 {
		runtime.GOMAXPROCS(2)
		defer runtime.GOMAXPROCS(previous)
	}
	const contenders, rounds = 64, 200
	for _, tc := range []struct {
		name            string
		limit, occupied int
	}{
		{"single slot", 1, 0},
		{"last slot", 8, 7},
		{"several slots", 8, 4},
		{"already full", 8, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for round := range rounds {
				func() {
					var tracker inFlightTracker
					for range tc.occupied {
						if !tracker.tryAcquire(tc.limit) {
							t.Fatal("initial acquisition failed")
						}
					}
					ready := make(chan struct{}, contenders)
					results := make(chan bool, contenders)
					start, release := make(chan struct{}), make(chan struct{})
					var wg sync.WaitGroup
					var startOnce, finishOnce sync.Once
					startAll := func() { startOnce.Do(func() { close(start) }) }
					finish := func() {
						startAll() // also unblock workers if readiness/assertions fail
						finishOnce.Do(func() {
							close(release)
							wg.Wait()
							for range tc.occupied {
								tracker.active.Add(-1)
							}
						})
					}
					defer finish()
					wg.Add(contenders)
					for range contenders {
						go func() {
							defer wg.Done()
							ready <- struct{}{}
							<-start
							acquired := tracker.tryAcquire(tc.limit)
							results <- acquired
							if acquired {
								<-release
								tracker.active.Add(-1)
							}
						}()
					}
					for range contenders {
						waitInFlight(t, ready)
					}
					startAll()
					admitted := 0
					for range contenders {
						if waitInFlight(t, results) {
							admitted++
						}
					}
					if want := tc.limit - tc.occupied; admitted != want {
						t.Fatalf("round %d: admitted %d, want %d; active %d, cap %d", round, admitted, want, tracker.active.Load(), tc.limit)
					}
					if got := tracker.active.Load(); got != int64(tc.occupied+admitted) || got > int64(tc.limit) {
						t.Fatalf("round %d: active %d, occupied %d, admitted %d, cap %d", round, got, tc.occupied, admitted, tc.limit)
					}
					finish()
					if got := tracker.active.Load(); got != 0 {
						t.Fatalf("round %d: active after all releases = %d, want 0", round, got)
					}
				}()
			}
		})
	}
}

func TestMaxInFlightClassificationAtCapacity(t *testing.T) {
	request := toolCallBody("a")
	notification := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`
	response := `{"jsonrpc":"2.0","id":1,"result":{}}`
	for _, tc := range []struct {
		name, method, body string
		want               int
	}{
		{"request", http.MethodPost, request, http.StatusTooManyRequests},
		{"idless tool call", http.MethodPost, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"a"}}`, http.StatusTooManyRequests},
		{"idless ping", http.MethodPost, `{"jsonrpc":"2.0","method":"ping"}`, http.StatusTooManyRequests},
		{"notification", http.MethodPost, notification, http.StatusOK},
		{"result response", http.MethodPost, response, http.StatusOK},
		{"error response", http.MethodPost, `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"failed"}}`, http.StatusOK},
		{"control batch", http.MethodPost, "[" + notification + "," + response + "]", http.StatusOK},
		{"request in batch", http.MethodPost, "[" + notification + "," + request + "]", http.StatusTooManyRequests},
		{"standalone GET", http.MethodGet, "", http.StatusOK},
		{"empty DELETE", http.MethodDelete, "", http.StatusOK},
		{"GET with body", http.MethodGet, request, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := NewKeeper()
			cfg := config.RateLimitConfig{Enabled: true, MaxInFlight: 1}
			wrap := k.InFlight(&cfg)
			stop := holdInFlight(t, wrap)
			called := false
			h := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				if got := k.inFlight.active.Load(); got != 1 {
					t.Errorf("exempt request changed active count to %d", got)
				}
			}))
			body := strings.NewReader(tc.body)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(tc.method, "/", body))
			if w.Code != tc.want || called != (tc.want == http.StatusOK) {
				t.Fatalf("status %d, downstream called %t; want %d", w.Code, called, tc.want)
			}
			if body.Len() != 0 {
				t.Fatal("body was not read before classification/admission")
			}
			if got := k.inFlight.active.Load(); got != 1 {
				t.Fatalf("active count = %d, want 1", got)
			}
			stop()
			if got := k.inFlight.active.Load(); got != 0 {
				t.Fatalf("active count after completion = %d", got)
			}
		})
	}
}

func TestMaxInFlightOff(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *config.RateLimitConfig
	}{
		{"zero cap", &config.RateLimitConfig{Enabled: true}},
		{"disabled limiter", &config.RateLimitConfig{MaxInFlight: 1}},
		{"nil configuration", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := NewKeeper()
			wrap := k.InFlight(tc.cfg)
			first, second := holdInFlight(t, wrap), holdInFlight(t, wrap)
			if got := k.inFlight.active.Load(); got != 2 {
				t.Fatalf("active count = %d, want 2", got)
			}
			// A wrapper constructed after enabling a cap sees both requests.
			cfg := config.RateLimitConfig{Enabled: true, MaxInFlight: 1}
			current := k.InFlight(&cfg)
			for _, finish := range []func(){first, second} {
				if got := concurrencyStatus(current); got != http.StatusTooManyRequests {
					t.Fatalf("enabled cap ignored tracked requests: status %d", got)
				}
				finish()
			}
			if got := k.inFlight.active.Load(); got != 0 || concurrencyStatus(current) != http.StatusOK {
				t.Fatalf("completion did not restore capacity: active count %d", got)
			}
		})
	}
}

func TestMaxInFlightDownstreamBodyAndRelease(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			k := NewKeeper()
			cfg := config.RateLimitConfig{Enabled: true, MaxInFlight: 1}
			body := toolCallBody("a")
			called := false
			h := k.InFlight(&cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				if got := k.inFlight.active.Load(); got != 1 {
					t.Errorf("active count in handler = %d, want 1", got)
				}
				got, err := io.ReadAll(r.Body)
				if err != nil || string(got) != body {
					t.Errorf("downstream body = %q, error %v", got, err)
				}
				w.WriteHeader(status)
			}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
			if !called || w.Code != status || k.inFlight.active.Load() != 0 {
				t.Fatalf("called %t, status %d, active %d", called, w.Code, k.inFlight.active.Load())
			}
		})
	}
}

func TestMaxInFlightPerToolRejectionReleasesSlot(t *testing.T) {
	cfg := config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000, MaxInFlight: 1, PerTool: true, ToolRPS: 0.001, ToolBurst: 1}
	k := NewKeeper()
	chain := concurrencyChain(k, &cfg)
	calls := 0
	h := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	for i, tool := range []string{"a", "a", "b"} {
		w := toolCall(h, tool)
		want := http.StatusOK
		if i == 1 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want || k.inFlight.active.Load() != 0 {
			t.Fatalf("call %d: status %d (want %d), held slots %d", i, w.Code, want, k.inFlight.active.Load())
		}
	}
	if calls != 2 {
		t.Fatalf("handler called %d times, want 2", calls)
	}
}

func TestMaxInFlightGlobalRateCheckFirst(t *testing.T) {
	cfg := config.RateLimitConfig{Enabled: true, RPS: 0.001, Burst: 2, MaxInFlight: 1}
	k := NewKeeper()
	chain := concurrencyChain(k, &cfg)
	inner := chain(okHandler())
	outer := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rejected := httptest.NewRecorder()
		inner.ServeHTTP(rejected, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(toolCallBody("a"))))
		if rejected.Code != http.StatusTooManyRequests || k.inFlight.active.Load() != 1 {
			t.Fatal("concurrency rejection changed the active count")
		}
	}))
	outer.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", strings.NewReader(toolCallBody("a"))))
	// Both tokens were spent, including the concurrency-rejected request.
	// GET bypasses the concurrency cap but still has to pass the rate check.
	rejected := httptest.NewRecorder()
	inner.ServeHTTP(rejected, httptest.NewRequest(http.MethodGet, "/", nil))
	if rejected.Code != http.StatusTooManyRequests || k.inFlight.active.Load() != 0 {
		t.Fatal("global rate check was bypassed or leaked a slot")
	}
}

func TestMaxInFlightConcurrentReleases(t *testing.T) {
	const capacity = 32
	cfg := config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000, MaxInFlight: capacity}
	k := NewKeeper()
	chain := concurrencyChain(k, &cfg)
	// A second wave verifies that all slots, and no extra slots, are reusable.
	for range 2 {
		func() {
			entered, release := make(chan struct{}, capacity), make(chan struct{})
			results := make(chan int, capacity)
			var wg sync.WaitGroup
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer func() { unblock(); wg.Wait() }()
			h := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { entered <- struct{}{}; <-release }))
			for range capacity {
				wg.Add(1)
				go func() {
					defer wg.Done()
					w := httptest.NewRecorder()
					h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(toolCallBody("a"))))
					results <- w.Code
				}()
			}
			for range capacity {
				waitInFlight(t, entered)
			}
			if got := k.inFlight.active.Load(); got != capacity {
				t.Fatalf("active count = %d, want %d", got, capacity)
			}
			if got := concurrencyStatus(chain); got != http.StatusTooManyRequests {
				t.Fatalf("full wave admitted another request: %d", got)
			}
			unblock() // broadcast lets all handlers release their slots concurrently
			for range capacity {
				if got := waitInFlight(t, results); got != http.StatusOK {
					t.Fatalf("admitted request: status %d", got)
				}
			}
			if got := k.inFlight.active.Load(); got != 0 {
				t.Fatalf("active count after concurrent releases = %d", got)
			}
		}()
	}
}

type inFlightHeaderObserver struct {
	*httptest.ResponseRecorder
	observe func()
}

func (w *inFlightHeaderObserver) WriteHeader(code int) {
	w.observe()
	w.ResponseRecorder.WriteHeader(code)
}

func TestMaxInFlightTokenBucketRejectionDoesNotAcquire(t *testing.T) {
	cfg := config.RateLimitConfig{Enabled: true, RPS: 0.001, Burst: 1, MaxInFlight: 2}
	k := NewKeeper()
	chain := concurrencyChain(k, &cfg)
	stop := holdInFlight(t, chain) // spend the token while keeping one slot occupied
	observed, called := false, false
	w := &inFlightHeaderObserver{ResponseRecorder: httptest.NewRecorder(), observe: func() {
		observed = true
		// Observe during the rejection, before a misplaced defer could hide an
		// accidental acquisition by releasing the slot on handler return.
		if got := k.inFlight.active.Load(); got != 1 {
			t.Errorf("rate rejection acquired a slot: active count %d, want 1", got)
		}
	}}
	chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true })).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(toolCallBody("a"))))
	if !observed || called || w.Code != http.StatusTooManyRequests || k.inFlight.active.Load() != 1 {
		t.Fatal("rate rejection bypassed ordering or changed slot count")
	}
	stop()
	if k.inFlight.active.Load() != 0 {
		t.Fatal("held request did not release its slot")
	}
}

// holdInFlight returns only after admission, and its stop function waits for
// the old handler's deferred release. Cleanup also owns the request goroutine.
func holdInFlight(t *testing.T, middleware func(http.Handler) http.Handler) func() {
	t.Helper()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	w := httptest.NewRecorder()
	stop := func() {
		once.Do(func() { close(release) })
		waitInFlight(t, done)
		if w.Code != http.StatusOK {
			t.Errorf("held request finished with status %d", w.Code)
		}
	}
	t.Cleanup(stop)
	h := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-release }))
	go func() {
		defer close(done)
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(toolCallBody("a"))))
	}()
	select {
	case <-entered:
	case <-done:
		t.Fatalf("held request was rejected with status %d", w.Code)
	case <-time.After(5 * time.Second):
		t.Fatal("held request was not admitted")
	}
	return stop
}

func concurrencyStatus(middleware func(http.Handler) http.Handler) int {
	w := httptest.NewRecorder()
	middleware(okHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(toolCallBody("a"))))
	return w.Code
}

func TestKeeperConcurrencyStateIsIndependent(t *testing.T) {
	cfg := config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000, MaxInFlight: 1}
	k := NewKeeper()
	stop := holdInFlight(t, concurrencyChain(k, &cfg))
	if got := concurrencyStatus(concurrencyChain(k, &cfg)); got != http.StatusTooManyRequests {
		t.Fatal("handlers from the same Keeper did not share the tracker")
	}
	var absent *Keeper
	for _, mw := range []func(http.Handler) http.Handler{
		concurrencyChain(NewKeeper(), &cfg),
		concurrencyChain(absent, &cfg),
	} {
		if got := concurrencyStatus(mw); got != http.StatusOK {
			t.Fatalf("independent tracker was limited: status %d", got)
		}
	}
	stop()
}

func TestKeeperConcurrencyChangeKeepsTokenBuckets(t *testing.T) {
	k := NewKeeper()
	cfg := config.RateLimitConfig{Enabled: true, RPS: 0.001, Burst: 1, PerTool: true, ToolRPS: 0.001, ToolBurst: 1, MaxInFlight: 1}
	old := k.For(cfg)
	if !old.global.Allow() || !old.getToolLimiter("a").Allow() {
		t.Fatal("new token buckets were empty")
	}
	// Tracking with a disabled or absent config must not replace bucket state.
	for _, disabled := range []*config.RateLimitConfig{nil, {RPS: 2000, Burst: 2000, MaxInFlight: 99}} {
		if got := concurrencyStatus(k.InFlight(disabled)); got != http.StatusOK {
			t.Fatal("disabled cap enforced a limit")
		}
	}
	cfg.MaxInFlight = 3
	current := k.For(cfg)
	if current.global.Allow() || current.getToolLimiter("a").Allow() {
		t.Fatal("changing only the cap refilled a token bucket")
	}
}

// bodyReadError returns an error after any prefix supplied by io.MultiReader.
type bodyReadError struct{ err error }

func (r bodyReadError) Read([]byte) (int, error) { return 0, r.err }

func TestReadBodyAndReset(t *testing.T) {
	readErr := errors.New("upload interrupted")
	for _, tc := range []struct {
		name    string
		reader  io.Reader
		want    string
		wantErr error
	}{
		{"nil body", nil, "", nil},
		{"empty body", strings.NewReader(""), "", nil},
		{"complete body", strings.NewReader(toolCallBody("a")), toolCallBody("a"), nil},
		{"read error", bodyReadError{readErr}, "", readErr},
		{"partial read error", io.MultiReader(strings.NewReader("partial"), bodyReadError{readErr}), "", readErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Body = nil
			if tc.reader != nil {
				r.Body = io.NopCloser(tc.reader)
			}
			body, err := readBodyAndReset(r)
			if !errors.Is(err, tc.wantErr) || string(body) != tc.want {
				t.Fatalf("body %q, error %v; want %q, %v", body, err, tc.want, tc.wantErr)
			}
			if err != nil {
				if body != nil {
					t.Fatal("failed read returned partial bytes as a usable body")
				}
				return
			}
			if r.Body != nil {
				restored, err := io.ReadAll(r.Body)
				if err != nil || string(restored) != tc.want {
					t.Fatalf("restored body %q, error %v; want %q", restored, err, tc.want)
				}
			} else if tc.reader != nil {
				t.Fatal("successful read did not restore body")
			}
		})
	}
}

func TestMaxInFlightBodyReadFailure(t *testing.T) {
	for _, prefix := range []string{"", toolCallBody("a")} {
		name := "read error"
		if prefix != "" {
			name = "partial read error"
		}
		t.Run(name, func(t *testing.T) {
			k := NewKeeper()
			cfg := config.RateLimitConfig{Enabled: true, MaxInFlight: 1}
			called := false
			h := k.InFlight(&cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Body = io.NopCloser(io.MultiReader(strings.NewReader(prefix), bodyReadError{errors.New("upload interrupted")}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || called || k.inFlight.active.Load() != 0 ||
				!strings.Contains(w.Body.String(), `"code":"bad_request"`) {
				t.Fatalf("status %d, downstream called %t, active %d, body %s", w.Code, called, k.inFlight.active.Load(), w.Body.String())
			}
			if got := concurrencyStatus(k.InFlight(&cfg)); got != http.StatusOK {
				t.Fatalf("read failure leaked capacity: status %d", got)
			}
		})
	}
}
