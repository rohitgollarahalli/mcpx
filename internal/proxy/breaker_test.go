package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/breaker"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
)

func breakerGateway(t *testing.T, url string, cfg breaker.Config) (*proxy.Gateway, *metrics.Collector) {
	t.Helper()
	c := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: url, Transport: "http"}}}
	al, _ := audit.New(config.AuditConfig{})
	mc := metrics.New()
	bm := breaker.NewManager(cfg, true)
	gw, err := proxy.New(c, policy.New(c.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, nil, mc, nil)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	return gw, mc
}

func callOnce(gw *proxy.Gateway) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`))
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	return rec
}

// TestGateway_BreakerOpensOn5xx: repeated 5xx responses open the breaker;
// the next request gets an instant 503 without touching the backend.
func TestGateway_BreakerOpensOn5xx(t *testing.T) {
	var hits int
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(backend.Close)

	gw, mc := breakerGateway(t, backend.URL, breaker.Config{FailureThreshold: 3})

	for i := 0; i < 3; i++ {
		if rec := callOnce(gw); rec.Code != http.StatusInternalServerError {
			t.Fatalf("request %d: status = %d, want 500 passed through", i+1, rec.Code)
		}
	}
	if hits != 3 {
		t.Fatalf("backend hits = %d, want 3", hits)
	}

	// Breaker is now open: request must fail fast as a JSON-RPC error and
	// never reach the backend.
	rec := callOnce(gw)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 from open breaker", rec.Code)
	}
	if hits != 3 {
		t.Fatalf("backend hits = %d after breaker opened, want still 3", hits)
	}
	if body := rec.Body.String(); !strings.Contains(body, "circuit open") || !strings.Contains(body, "jsonrpc") {
		t.Errorf("expected JSON-RPC circuit-open error, got %s", body)
	}

	// Trip metric recorded.
	mrec := httptest.NewRecorder()
	mc.Handler()(mrec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := mrec.Body.String()
	if !strings.Contains(out, "mcpx_breaker_trips_total 1") {
		t.Errorf("expected one breaker trip in metrics:\n%s", out)
	}
	if !strings.Contains(out, `mcpx_breaker_state{server="up"} 1`) {
		t.Errorf("expected open breaker state in metrics:\n%s", out)
	}
}

// TestGateway_BreakerCountsTransportErrors: a dead backend (connection
// refused) trips the breaker via the proxy ErrorHandler path.
func TestGateway_BreakerCountsTransportErrors(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	dead.Close() // closed immediately: connections will be refused

	gw, _ := breakerGateway(t, dead.URL, breaker.Config{FailureThreshold: 2})

	for i := 0; i < 2; i++ {
		if rec := callOnce(gw); rec.Code != http.StatusBadGateway {
			t.Fatalf("request %d: status = %d, want 502", i+1, rec.Code)
		}
	}
	if rec := callOnce(gw); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 after transport errors tripped breaker", rec.Code)
	}
}

// TestGateway_BreakerRecoversOnSuccess: success resets the failure streak,
// so intermittent failures below the threshold never open the breaker.
func TestGateway_BreakerRecoversOnSuccess(t *testing.T) {
	var fail bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(backend.Close)

	gw, _ := breakerGateway(t, backend.URL, breaker.Config{FailureThreshold: 2})

	fail = true
	callOnce(gw) // one failure
	fail = false
	callOnce(gw) // success resets the streak
	fail = true
	callOnce(gw) // one failure again — still under threshold

	if rec := callOnce(gw); rec.Code == http.StatusServiceUnavailable {
		t.Fatal("breaker must not open on non-consecutive failures")
	}
}

// Requests that fail before they reach the backend, or because the client
// left, say nothing about the backend: they must not open the circuit
// breaker, or one client could keep a healthy backend unavailable to all.
func TestGateway_BreakerIgnoresRequestShapingErrors(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{}, 16)
	release := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("X-Block") != "" {
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(backend.Close)
	// Registered after Close so it runs first: Close waits for the handlers.
	t.Cleanup(func() { close(release) })

	const threshold = 3
	build := func(t *testing.T, headers map[string]string) *proxy.Gateway {
		c := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: backend.URL, Transport: "http", Headers: headers}}}
		al, _ := audit.New(config.AuditConfig{})
		gw, err := proxy.New(c, policy.New(c.Servers, nil), al, integrity.NewStore(integrity.ModeOff), breaker.NewManager(breaker.Config{FailureThreshold: threshold}, true), nil, metrics.New(), nil)
		if err != nil {
			t.Fatalf("proxy.New: %v", err)
		}
		return gw
	}
	t.Run("client gone before the call", func(t *testing.T) {
		gw := build(t, nil)
		for i := 0; i < 2*threshold; i++ {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			req := httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)).WithContext(ctx)
			gw.ServeHTTP(httptest.NewRecorder(), req)
		}
		if rec := callOnce(gw); rec.Code == http.StatusServiceUnavailable {
			t.Fatalf("breaker opened by client cancellations: %s", rec.Body.String())
		}
	})
	t.Run("client gone while the backend is working", func(t *testing.T) {
		gw := build(t, nil)
		for i := 0; i < 2*threshold; i++ {
			ctx, cancel := context.WithCancel(context.Background())
			req := httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)).WithContext(ctx)
			req.Header.Set("X-Block", "1")
			done := make(chan struct{})
			go func() { gw.ServeHTTP(httptest.NewRecorder(), req); close(done) }()
			select {
			case <-started:
			case <-time.After(10 * time.Second):
				t.Fatal("backend never received the request")
			}
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("gateway did not return after the client left")
			}
		}
		if rec := callOnce(gw); rec.Code == http.StatusServiceUnavailable {
			t.Fatalf("breaker opened by clients that left: %s", rec.Body.String())
		}
	})
	t.Run("request refused by the transport before any connection", func(t *testing.T) {
		// A header name the transport refuses to send: the failure is in
		// the gateway's own request, not in the backend.
		gw := build(t, map[string]string{"Bad Header": "x"})
		hits.Store(0)
		for i := 0; i < 2*threshold; i++ {
			if rec := callOnce(gw); rec.Code != http.StatusBadGateway {
				t.Fatalf("request %d: status %d, want 502", i, rec.Code)
			}
		}
		if rec := callOnce(gw); rec.Code == http.StatusServiceUnavailable {
			t.Fatalf("breaker opened by errors raised before the backend was contacted: %s", rec.Body.String())
		}
		if n := hits.Load(); n != 0 {
			t.Fatalf("backend was contacted %d times", n)
		}
	})
	t.Run("refused paths and bodies", func(t *testing.T) {
		gw := build(t, nil)
		for i := 0; i < 2*threshold; i++ {
			gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp/up/%2e%2e/x", strings.NewReader(`{}`)))
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(`[{}]`)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("batch: status %d", rec.Code)
			}
		}
		if rec := callOnce(gw); rec.Code == http.StatusServiceUnavailable {
			t.Fatalf("breaker opened by refused requests: %s", rec.Body.String())
		}
	})
	t.Run("unsupported methods", func(t *testing.T) {
		gw := build(t, nil)
		for i := 0; i < 2*threshold; i++ {
			gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodConnect, "/mcp/up", nil))
		}
		if rec := callOnce(gw); rec.Code == http.StatusServiceUnavailable {
			t.Fatalf("breaker opened by CONNECT requests: %s", rec.Body.String())
		}
	})
}

// TestGateway_BreakerGaugeLeavesOpenOnIdleBackend: after the breaker trips
// and the cooldown passes with no request, a scrape no longer reports 1
// (open), and the scrape itself sends nothing to the backend (#286).
func TestGateway_BreakerGaugeLeavesOpenOnIdleBackend(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(backend.Close)

	const cooldown = 200 * time.Millisecond
	gw, mc := breakerGateway(t, backend.URL, breaker.Config{FailureThreshold: 1, Cooldown: cooldown})
	scrape := func() string {
		rec := httptest.NewRecorder()
		mc.Handler()(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}

	callOnce(gw) // 500 trips the breaker
	if out := scrape(); !strings.Contains(out, `mcpx_breaker_state{server="up"} 1`) {
		t.Fatalf("expected open breaker right after the trip:\n%s", out)
	}
	time.Sleep(cooldown + 50*time.Millisecond)
	before := hits.Load()
	out := scrape()
	if strings.Contains(out, `mcpx_breaker_state{server="up"} 1`) {
		t.Fatalf("idle breaker still reported open after the cooldown:\n%s", out)
	}
	if !strings.Contains(out, `mcpx_breaker_state{server="up"} 2`) {
		t.Errorf("expected half-open (2) after the cooldown:\n%s", out)
	}
	if hits.Load() != before {
		t.Errorf("a scrape reached the backend")
	}
	// The scrape did not take the probe slot: the next request is still
	// admitted as the probe and reaches the backend.
	callOnce(gw)
	if hits.Load() != before+1 {
		t.Errorf("probe after the cooldown was not sent (hits %d, want %d)", hits.Load(), before+1)
	}
	if out := scrape(); !strings.Contains(out, `mcpx_breaker_state{server="up"} 1`) {
		t.Errorf("failed probe should reopen the breaker:\n%s", out)
	}
}
