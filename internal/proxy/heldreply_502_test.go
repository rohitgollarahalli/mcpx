package proxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/breaker"
	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// brokenReplyBackend is a backend whose JSON reply to the cached tool "search" goes
// wrong after its headers. While broken is false it answers properly. Every
// reply carries headers the gateway must not pass into a 502.
func brokenReplyBackend(t *testing.T, mode string) (url string, broken *atomic.Bool) {
	t.Helper()
	broken = new(atomic.Bool)
	broken.Store(true)
	stop := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("X-Backend-Secret", "leak-me")
		h.Set("Set-Cookie", "sid=backend")
		h.Set("Etag", `"backend"`)
		if !broken.Load() {
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
			return
		}
		h.Set("Content-Length", "500")
		w.WriteHeader(http.StatusOK)
		switch mode {
		case "stall": // some bytes, then nothing
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,`)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-stop:
			}
		case "reset-after-headers": // headers, then the connection drops
			w.(http.Flusher).Flush()
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				conn.Close()
			}
		case "reset-mid-body": // some bytes, then the connection drops
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,`)
			w.(http.Flusher).Flush()
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				conn.Close()
			}
		}
	}))
	t.Cleanup(func() { close(stop); ts.Close() })
	return ts.URL, broken
}

// brokenReplyGateway serves one cached tool "search" on a real listener, with a
// breaker that opens after two failures.
func brokenReplyGateway(t *testing.T, url string, timeout time.Duration) (front string, mc *metrics.Collector) {
	t.Helper()
	return brokenReplyGatewayWith(t, url, timeout, nil, nil)
}

func brokenReplyGatewayWith(t *testing.T, url string, timeout time.Duration, insp *config.InspectionConfig, lim *config.LimitsConfig, cc ...cache.Config) (front string, mc *metrics.Collector) {
	t.Helper()
	cfg := &config.Config{Inspection: insp, Limits: lim, Servers: []config.ServerConfig{{
		Name: "up", URL: url, Transport: "http", RequestTimeout: config.Duration(timeout),
		Cache: &config.ServerCacheConfig{Tools: map[string]config.CacheRule{"search": {}}},
	}}}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	mc = metrics.New()
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2, Cooldown: time.Minute}, true)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), mc, cache.New(append(cc, cache.Config{})[0], true))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(gw)
	t.Cleanup(ts.Close)
	return ts.URL, mc
}

type brokenReplyAnswer struct {
	status int
	header http.Header
	raw    string
	err    error
}

func brokenReplyCall(t *testing.T, front, id string) brokenReplyAnswer {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"search","arguments":{"q":"q` + id + `"}}}`
	req, _ := http.NewRequest(http.MethodPost, front+"/mcp/up", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return brokenReplyAnswer{err: err}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return brokenReplyAnswer{status: resp.StatusCode, header: resp.Header, raw: string(b), err: err}
}

// A plain JSON reply to a cached tool is held until it is whole. When its body
// fails before that, nothing has gone to the client, so it gets the documented
// 502 JSON-RPC error with its request id, and none of the headers the backend
// had already set; the gateway's own headers stay. One failed request is one
// failure for the circuit breaker, two open it (#263).
func TestHeldReplyThatFailsGets502(t *testing.T) {
	const timeout = 400 * time.Millisecond
	cases := map[string]string{
		"body stalls past request_timeout": "stall",
		"reset after the headers":          "reset-after-headers",
		"reset in the middle of the body":  "reset-mid-body",
	}
	for name, mode := range cases {
		t.Run(name, func(t *testing.T) {
			url, broken := brokenReplyBackend(t, mode)
			front, mc := brokenReplyGateway(t, url, timeout)

			a := brokenReplyCall(t, front, "41")
			if a.err != nil {
				t.Fatalf("client got no HTTP reply: %v", a.err)
			}
			if a.status != http.StatusBadGateway {
				t.Fatalf("status %d, want 502: %s", a.status, a.raw)
			}
			var rep rpcReply
			if err := json.Unmarshal([]byte(a.raw), &rep); err != nil || rep.Error == nil || string(rep.ID) != "41" || rep.Error.Code != -32000 {
				t.Fatalf("want a JSON-RPC error with id 41 and code -32000, got %q (%v)", a.raw, err)
			}
			if mode == "stall" {
				want := `upstream error: reply from server "up" was not complete within 400ms (request_timeout)`
				if rep.Error.Message != want {
					t.Fatalf("message %q, want %q", rep.Error.Message, want)
				}
			} else if want := `upstream error: reply from server "up" was cut off before it was complete`; rep.Error.Message != want {
				t.Fatalf("message %q, want %q", rep.Error.Message, want)
			}
			for _, k := range []string{"X-Backend-Secret", "Set-Cookie", "Etag"} {
				if v := a.header.Get(k); v != "" {
					t.Errorf("backend header %s=%q leaked into the 502", k, v)
				}
			}
			if a.header.Get("Content-Type") != "application/json" {
				t.Errorf("Content-Type %q", a.header.Get("Content-Type"))
			}
			if got := a.header.Get(proxy.CacheHeader); got != "miss" {
				t.Errorf("gateway header %s = %q, want miss", proxy.CacheHeader, got)
			}

			// A stalled body is one failure for the breaker: one does not open
			// a circuit with failure_threshold 2, two do. A reset is not
			// counted, as on the uncached path: any number of them leave the
			// circuit closed.
			broken.Store(false)
			if b := brokenReplyCall(t, front, "42"); b.err != nil || b.status != http.StatusOK {
				t.Fatalf("after one failure the next call got %d, err %v: %s", b.status, b.err, b.raw)
			}
			broken.Store(true)
			for i := 0; i < 3; i++ {
				if c := brokenReplyCall(t, front, "43"); c.status != http.StatusBadGateway {
					t.Fatalf("failing call %d: status %d, err %v", i, c.status, c.err)
				}
				if i == 1 && mode == "stall" {
					break
				}
			}
			c := brokenReplyCall(t, front, "44")
			trips := strings.Contains(metricsBody(t, mc), "mcpx_breaker_trips_total 1")
			if mode == "stall" {
				if c.status != http.StatusServiceUnavailable || !trips {
					t.Fatalf("two stalled bodies: status %d (want 503, circuit open), trip counted %v: %s", c.status, trips, c.raw)
				}
			} else if c.status != http.StatusBadGateway || trips {
				t.Fatalf("a reset must not be counted: after three, status %d (want 502, circuit closed), trip counted %v", c.status, trips)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// firstReadSignal tells, once, that the first bytes of a reply body have been
// read by whoever holds the body.
type firstReadSignal struct {
	io.ReadCloser
	signal chan<- struct{}
	done   bool
}

func (b *firstReadSignal) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 && !b.done {
		b.done = true
		b.signal <- struct{}{}
	}
	return n, err
}

// signalHeld returns a channel that gets one signal per backend reply, when
// the gateway reads the first bytes of a 200 reply from server "up" while on
// reports true. For a cached tool that is the moment the gateway is holding
// the reply.
func signalHeld(gw *proxy.Gateway, on func() bool) <-chan struct{} {
	held := make(chan struct{}, 1)
	proxy.WrapBackendTransport(gw, "up", func(rt http.RoundTripper) http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp, err := rt.RoundTrip(r)
			if err == nil && resp.StatusCode == http.StatusOK && on() {
				resp.Body = &firstReadSignal{ReadCloser: resp.Body, signal: held}
			}
			return resp, err
		})
	})
	return held
}

// heldBackstop only turns a hang into a failure, so a regression cannot stall
// the whole package until go test's own timeout. It never decides a pass: every
// wait that uses it is for a signal that comes at once when the code is right.
const heldBackstop = 30 * time.Second

func awaitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(heldBackstop):
		t.Fatalf("still waiting for %s after %v", what, heldBackstop)
	}
}

// abandonHeld sends the cached search call to front, waits until the gateway
// is holding the reply, and then leaves by cancelling the request. It fails
// the test if the client is answered instead.
func abandonHeld(t *testing.T, front string, held <-chan struct{}, call int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, front+"/mcp/up", strings.NewReader(searchCall))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "")
	type answer struct {
		status int
		raw    string
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- answer{err: err}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		done <- answer{status: resp.StatusCode, raw: string(b)}
	}()
	select {
	case <-held: // the gateway has the first bytes and is holding the reply
	case a := <-done:
		t.Fatalf("call %d: answered before the gateway held the reply: %d %q (err %v)", call, a.status, a.raw, a.err)
	case <-time.After(heldBackstop):
		t.Fatalf("call %d: the gateway never held the reply within %v", call, heldBackstop)
	}
	cancel() // the client leaves
	select {
	case a := <-done:
		if !errors.Is(a.err, context.Canceled) {
			t.Fatalf("call %d: want the client to have left (context canceled), got %d %q (err %v)", call, a.status, a.raw, a.err)
		}
	case <-time.After(heldBackstop):
		t.Fatalf("call %d: the client did not return within %v of cancelling", call, heldBackstop)
	}
}

// The client leaves while the reply is held: nothing to answer, nothing counted
// against the backend, and the gateway keeps serving.
//
// No wall-clock time decides the outcome (#318). A wrapper around the
// gateway's transport says when the first bytes of the reply have reached the
// gateway, which is when it is holding the reply. The client leaves at that
// moment by cancelling its request context, and the test then waits for the
// backend to see the cancel and for the gateway's handler to return, which is
// when the outcome has been recorded.
//
// Waiting for the handler also keeps the two abandoned calls apart. The old
// version sent the second identical call while the first one's handler could
// still be running, so the second became a cache follower. When the leader
// gave up, the follower made its own call, which is not held, and the
// backend's 200 headers reached the client before its 300 ms timeout.
func TestHeldReplyAbandonedByClientIsNotABackendFailure(t *testing.T) {
	var broken atomic.Bool
	broken.Store(true)
	gone := make(chan struct{}, 1)
	stop := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if !broken.Load() {
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
			return
		}
		w.Header().Set("Content-Length", "500")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,`)
		w.(http.Flusher).Flush() // the reply is now stalled, half sent
		select {
		case <-r.Context().Done():
			gone <- struct{}{}
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); be.Close() })

	cfg := &config.Config{Servers: []config.ServerConfig{{
		Name: "up", URL: be.URL, Transport: "http", RequestTimeout: config.Duration(time.Minute),
		Cache: &config.ServerCacheConfig{Tools: map[string]config.CacheRule{"search": {}}},
	}}}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	mc := metrics.New()
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2, Cooldown: time.Minute}, true)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), mc, cache.New(cache.Config{}, true))
	if err != nil {
		t.Fatal(err)
	}
	held := signalHeld(gw, broken.Load)
	// handled is signalled when the gateway has finished with a request, that
	// is, after it has recorded the outcome for the circuit breaker.
	handled := make(chan struct{}, 8)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { handled <- struct{}{} }()
		gw.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)

	// Twice, so that counting an abandoned reply as a failure would open the
	// circuit (failure_threshold is 2).
	for i := 0; i < 2; i++ {
		abandonHeld(t, front.URL, held, i)
		awaitSignal(t, gone, "the backend to see the cancel")
		awaitSignal(t, handled, "the gateway to finish the request")
	}
	if body := metricsBody(t, mc); strings.Contains(body, "mcpx_breaker_trips_total 1") {
		t.Fatalf("an abandoned reply opened the circuit:\n%s", body)
	}
	broken.Store(false)
	for i := 0; i < 3; i++ {
		if b := brokenReplyCall(t, front.URL, "9"); b.status != http.StatusOK {
			t.Fatalf("call %d after an abandoned reply: %d %s", i, b.status, b.raw)
		}
	}
}

// A guard, not a test of the fix (it passes without it): a request waiting
// behind the leader of a held reply that fails is not left hanging: it makes its own call. That call is not held (only the leader's
// is), so it is answered as before: a cut reply, bounded by request_timeout.
func TestHeldReplyFailureReleasesFollowers(t *testing.T) {
	url, _ := brokenReplyBackend(t, "stall")
	front, _ := brokenReplyGateway(t, url, 400*time.Millisecond)
	results := make(chan brokenReplyAnswer, 2)
	go func() { results <- brokenReplyCall(t, front, "7") }()
	time.Sleep(100 * time.Millisecond)
	go func() { results <- brokenReplyCall(t, front, "7") }()
	for i := 0; i < 2; i++ {
		select {
		case a := <-results:
			if a.err == nil && a.status != http.StatusBadGateway {
				t.Errorf("request %d got a complete %d from a backend that never finished: %s", i, a.status, a.raw)
			}
		case <-time.After(8 * time.Second):
			t.Fatalf("request %d still waiting after 8s", i)
		}
	}
}

// A reply that is not held (an error status goes straight through the capture
// writer) has its status line out before it fails: the gateway cannot answer 502 then, and the cut connection
// is what the client sees, as before.
func TestReplyAlreadySentIsStillCutNotAnswered502(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "500")
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, "partial")
		w.(http.Flusher).Flush()
		// Long enough (3x) for the proxy's 100ms flush timer to put the
		// status line and the partial body on the wire.
		time.Sleep(300 * time.Millisecond)
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			conn.Close()
		}
	}))
	t.Cleanup(be.Close)
	front, _ := brokenReplyGateway(t, be.URL, 2*time.Second)
	a := brokenReplyCall(t, front, "5")
	if a.err == nil || a.status != http.StatusInternalServerError || strings.Contains(a.raw, "upstream error") {
		t.Fatalf("want a cut reply, got status %d err %v body %q", a.status, a.err, a.raw)
	}
}

// Replies that the gateway cuts itself keep the old behaviour when they are
// held: the connection is cut, no 502 that blames the backend, and the breaker
// count is what it was.
func TestHeldReplyCutByTheGatewayKeepsOldBehaviour(t *testing.T) {
	t.Run("over limits.max_response_bytes", func(t *testing.T) {
		be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush() // chunked: the length is not known
			io.WriteString(w, strings.Repeat("x", 4096))
		}))
		t.Cleanup(be.Close)
		front, _ := brokenReplyGatewayWith(t, be.URL, 5*time.Second, nil, &config.LimitsConfig{MaxResponseBytes: 1024})
		for i := 0; i < 2; i++ {
			a := brokenReplyCall(t, front, "1")
			if a.err == nil || strings.Contains(a.raw, "upstream error") {
				t.Fatalf("call %d: want a cut reply, got %d %q (err %v)", i, a.status, a.raw, a.err)
			}
		}
		// Counted once each: two open the circuit (threshold 2).
		if c := brokenReplyCall(t, front, "2"); c.status != http.StatusServiceUnavailable {
			t.Fatalf("two over-size replies left the circuit closed: %d %s", c.status, c.raw)
		}
	})
	t.Run("tool_results warn, inspection timeout", func(t *testing.T) {
		url, _ := brokenReplyBackend(t, "stall")
		front, _ := brokenReplyGatewayWith(t, url, 5*time.Second,
			&config.InspectionConfig{ToolResults: "warn", ToolsListTimeout: config.Duration(300 * time.Millisecond)}, nil)
		for i := 0; i < 3; i++ {
			a := brokenReplyCall(t, front, "1")
			if a.err == nil || strings.Contains(a.raw, "upstream error") {
				t.Fatalf("call %d: want a cut reply, got %d %q (err %v)", i, a.status, a.raw, a.err)
			}
		}
		// Not counted, as before: the circuit stays closed.
		if c := brokenReplyCall(t, front, "2"); c.status == http.StatusServiceUnavailable {
			t.Fatalf("circuit opened by an inspection timeout: %s", c.raw)
		}
	})
}

// The documented limit of the fix: a reply that outgrows cache.max_body_bytes
// stops being held, so its status line is out before it stalls and the client
// gets the cut reply, not a 502.
func TestReplyOverCacheLimitIsStillCutWhenItStalls(t *testing.T) {
	stop := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, strings.Repeat("x", 2048))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); be.Close() })
	front, _ := brokenReplyGatewayWith(t, be.URL, 400*time.Millisecond, nil, nil, cache.Config{MaxBodyBytes: 512})
	a := brokenReplyCall(t, front, "3")
	if a.err == nil || a.status != http.StatusOK {
		t.Fatalf("want a cut 200, got %d %q (err %v)", a.status, a.raw, a.err)
	}
}

// Under inspection.tool_results: warn, a request_timeout stall or a real reset
// on a held reply gets the same 502 as with inspection off. Only the
// gateway's own inspection timeout keeps the old cut (see
// TestHeldReplyCutByTheGatewayKeepsOldBehaviour).
func TestHeldReplyUnderWarnGets502(t *testing.T) {
	cases := []struct {
		name, mode string
		scanCap    int64
		want       string
	}{
		{"stall", "stall", 0, "was not complete within 400ms (request_timeout)"},
		{"reset in the middle of the body", "reset-mid-body", 0, "was cut off before it was complete"},
		{"stall after the reply passed max_result_scan_bytes", "stall", 10, "was not complete within 400ms (request_timeout)"},
		{"reset after the reply passed max_result_scan_bytes", "reset-mid-body", 10, "was cut off before it was complete"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			url, _ := brokenReplyBackend(t, c.mode)
			insp := &config.InspectionConfig{ToolResults: "warn", MaxResultScanBytes: c.scanCap}
			front, _ := brokenReplyGatewayWith(t, url, 400*time.Millisecond, insp, nil)
			a := brokenReplyCall(t, front, "8")
			if a.err != nil || a.status != http.StatusBadGateway || !strings.Contains(a.raw, c.want) || !strings.Contains(a.raw, `"id":8`) {
				t.Fatalf("want a 502 with id 8 and %q, got %d %q (err %v)", c.want, a.status, a.raw, a.err)
			}
		})
	}
}

// A client that leaves while its reply is held is not answered and not
// audited as a 502 (a reply nobody received, blamed on the backend).
func TestHeldReplyAbandonedByClientIsNotAuditedAs502(t *testing.T) {
	url, _ := brokenReplyBackend(t, "stall")
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := &config.Config{Servers: []config.ServerConfig{{
		Name: "up", URL: url, Transport: "http", RequestTimeout: config.Duration(5 * time.Second),
		Cache: &config.ServerCacheConfig{Tools: map[string]config.CacheRule{"search": {}}},
	}}}
	al, err := audit.New(config.AuditConfig{Enabled: true, Output: "file", Path: path})
	if err != nil {
		t.Fatal(err)
	}
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 5, Cooldown: time.Minute}, true)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), metrics.New(), cache.New(cache.Config{}, true))
	if err != nil {
		t.Fatal(err)
	}
	held := signalHeld(gw, func() bool { return true })
	ts := httptest.NewServer(gw)
	t.Cleanup(ts.Close)

	// The client leaves once the gateway is holding the reply, not after a
	// fixed client timeout (#318).
	abandonHeld(t, ts.URL, held, 0)
	// The deadline is only a backstop: the entry is written when the gateway
	// finishes the request, soon after the cancel reaches it.
	var entry map[string]any
	deadline := time.Now().Add(heldBackstop)
	for entry == nil && time.Now().Before(deadline) {
		raw, _ := os.ReadFile(path)
		for _, l := range strings.Split(string(raw), "\n") {
			var e map[string]any
			if json.Unmarshal([]byte(l), &e) == nil && e["tool"] == "search" {
				entry = e
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if entry == nil {
		t.Fatalf("no audit entry within %v", heldBackstop)
	}
	if entry["status_code"] == float64(http.StatusBadGateway) {
		t.Errorf("a client that left was audited as a 502: %v", entry)
	}
}
