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
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// eventuallyAdmitted sends request after request until the breaker lets one
// through (any answer but the circuit-open 503), failing after a deadline.
func eventuallyAdmitted(t *testing.T, send func() int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if send() != http.StatusServiceUnavailable {
			return
		}
		time.Sleep(120 * time.Millisecond)
	}
	t.Fatal("the breaker stayed half-open: no later request was ever admitted")
}

// However a half-open probe ends, a later request is eventually admitted.
// Stdio backends: the probe may end in a notification (202), a refused method
// (405), a body that is not JSON-RPC (400) or a reply.
func TestHalfOpenProbeOutcomesNeverStickStdio(t *testing.T) {
	big := `{"jsonrpc":"2.0","id":1,"method":"test/big","params":5000}`
	list := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	probes := map[string]func(gw *proxy.Gateway) int{
		"notification": func(gw *proxy.Gateway) int {
			return post(gw, `{"jsonrpc":"2.0","method":"notifications/initialized"}`).Code
		},
		"get": func(gw *proxy.Gateway) int {
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp/up/", nil))
			return rec.Code
		},
		"delete": func(gw *proxy.Gateway) int {
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/mcp/up/", nil))
			return rec.Code
		},
		"not json-rpc": func(gw *proxy.Gateway) int { return post(gw, `{"confirm":true}`).Code },
		"empty body":   func(gw *proxy.Gateway) int { return post(gw, ``).Code },
		"reply":        func(gw *proxy.Gateway) int { return post(gw, list).Code },
		"reply over the limit": func(gw *proxy.Gateway) int {
			return post(gw, big).Code
		},
	}
	for name, probe := range probes {
		t.Run(name, func(t *testing.T) {
			sc := stdioServer(t)
			sc.Name = "up"
			cfg := &config.Config{Servers: []config.ServerConfig{sc}, Limits: &config.LimitsConfig{MaxResponseBytes: 1024}}
			al, _ := audit.New(config.AuditConfig{})
			sm := stdio.NewManager()
			t.Cleanup(sm.CloseAll)
			gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff),
				breaker.NewManager(breaker.Config{FailureThreshold: 1, Cooldown: 100 * time.Millisecond}, true), sm, metrics.New(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if rec := post(gw, big); rec.Code != http.StatusBadGateway {
				t.Fatalf("trip: status %d", rec.Code)
			}
			if rec := post(gw, list); rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("breaker not open: %d", rec.Code)
			}
			time.Sleep(150 * time.Millisecond)
			probe(gw) // the half-open probe
			eventuallyAdmitted(t, func() int { return post(gw, list).Code })
		})
	}
}

// The same for an http backend: whatever the probe's outcome.
func TestHalfOpenProbeOutcomesNeverStickHTTP(t *testing.T) {
	var mode atomic.Value
	mode.Store("fail")
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load().(string) {
		case "fail":
			w.WriteHeader(500)
		case "hang":
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "empty":
			w.WriteHeader(http.StatusNoContent)
		case "redirect":
			w.Header().Set("Location", "/x")
			w.WriteHeader(http.StatusFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}
	}))
	t.Cleanup(backend.Close)
	t.Cleanup(func() { close(release) })
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	probes := map[string]func(gw *proxy.Gateway){
		"reply":    func(gw *proxy.Gateway) { mode.Store("ok"); post(gw, ping) },
		"500":      func(gw *proxy.Gateway) { mode.Store("fail"); post(gw, ping) },
		"204":      func(gw *proxy.Gateway) { mode.Store("empty"); post(gw, ping) },
		"redirect": func(gw *proxy.Gateway) { mode.Store("redirect"); post(gw, ping) },
		"notification": func(gw *proxy.Gateway) {
			mode.Store("ok")
			post(gw, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		},
		"client cancelled in flight": func(gw *proxy.Gateway) {
			mode.Store("hang")
			ctx, cancel := context.WithCancel(context.Background())
			req := httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(ping)).WithContext(ctx)
			done := make(chan struct{})
			go func() { gw.ServeHTTP(httptest.NewRecorder(), req); close(done) }()
			select {
			case <-started:
			case <-time.After(10 * time.Second):
				t.Error("probe never reached the backend")
			}
			cancel()
			<-done
		},
		"client cancelled before the call": func(gw *proxy.Gateway) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(ping)).WithContext(ctx))
		},
	}
	for name, probe := range probes {
		t.Run(name, func(t *testing.T) {
			mode.Store("fail")
			gw, _ := breakerGateway(t, backend.URL, breaker.Config{FailureThreshold: 1, Cooldown: 100 * time.Millisecond})
			post(gw, ping)
			if rec := post(gw, ping); rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("breaker not open: %d", rec.Code)
			}
			time.Sleep(150 * time.Millisecond)
			probe(gw)
			mode.Store("ok")
			eventuallyAdmitted(t, func() int { return post(gw, ping).Code })
		})
	}
}
