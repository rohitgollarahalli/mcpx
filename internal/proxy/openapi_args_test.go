package proxy_test

import (
	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/breaker"
)

const headerSpec = `{
  "openapi": "3.1.0",
  "info": {"title": "H", "version": "1"},
  "paths": {
    "/things/{id}": {
      "get": {"operationId": "getThing",
        "parameters": [
          {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}},
          {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}]}
    }
  }
}`

// Arguments the gateway refuses (control bytes in a header value, a dot part
// in a path value) never reach the API and never count toward the circuit
// breaker; real outages still do.
func TestOpenAPI_BadArgumentsDoNotOpenTheBreaker(t *testing.T) {
	api := newRestAPI(t)
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2, Cooldown: time.Minute}, true)
	sc := openapiServer(t, api)
	p := filepath.Join(t.TempDir(), "h.json")
	if err := os.WriteFile(p, []byte(headerSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	sc.OpenAPI.Spec = p
	gw := openapiGateway(t, sc, gwOpts{breaker: bm})

	for _, args := range []string{`{"id":"1","X-Trace":"a\u0001b"}`, `{"id":"1","X-Trace":"\u007f"}`, `{"id":"../admin"}`,
		`{"id":"a/../b"}`, `{"id":"1","X-Trace":"x\ny"}`, `{"id":"..\\x"}`} {
		rec := gwCall(gw, "getThing", args)
		if _, isErr := toolResult(t, rec); !isErr || rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d, isError %v, want a tool error with 200", args, rec.Code, isErr)
		}
	}
	if api.calls.Load() != 0 {
		t.Fatalf("refused arguments reached the API %d times", api.calls.Load())
	}
	if rec := gwCall(gw, "getThing", `{"id":"ok"}`); rec.Code != http.StatusOK {
		t.Fatalf("a good call after six bad ones = %d: %s", rec.Code, rec.Body.String())
	}
	api.status.Store(http.StatusServiceUnavailable)
	for i := 0; i < 2; i++ {
		gwCall(gw, "getThing", `{"id":"x"}`)
	}
	if rec := gwCall(gw, "getThing", `{"id":"x"}`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("real upstream failures should open the breaker: %d", rec.Code)
	}
}

// A call refused before the API was contacted is neither a success nor a
// failure for the circuit breaker: a half-open probe that got one gives its
// slot back, the circuit stays half-open, and the next real call is the probe.
// Exit rows (openapi tools/call): bad path value, header control byte, missing
// argument, unknown argument, unknown tool, invalid params -> no verdict,
// slot released; API 5xx or unreachable -> failure; 2xx/4xx from the API ->
// success.
func TestOpenAPI_NotSentCallDoesNotConsumeTheHalfOpenProbe(t *testing.T) {
	for name, call := range map[string][2]string{
		"dot segment":      {"getThing", `{"id":"../x"}`},
		"header control":   {"getThing", `{"id":"1","X-Trace":"a\u0001b"}`},
		"missing argument": {"getThing", `{}`},
		"unknown argument": {"getThing", `{"id":"1","nope":1}`},
		"fullwidth dots":   {"getThing", `{"id":"．．"}`},
	} {
		t.Run(name, func(t *testing.T) {
			api := newRestAPI(t)
			bm := breaker.NewManager(breaker.Config{FailureThreshold: 2, Cooldown: 100 * time.Millisecond}, true)
			sc := openapiServer(t, api)
			p := filepath.Join(t.TempDir(), "h.json")
			if err := os.WriteFile(p, []byte(headerSpec), 0o600); err != nil {
				t.Fatal(err)
			}
			sc.OpenAPI.Spec = p
			gw := openapiGateway(t, sc, gwOpts{breaker: bm})
			api.status.Store(http.StatusServiceUnavailable)
			gwCall(gw, "getThing", `{"id":"x"}`)
			gwCall(gw, "getThing", `{"id":"x"}`)
			br := bm.Get("up")
			if br.State() != breaker.StateOpen {
				t.Fatalf("breaker %v, want open", br.State())
			}
			time.Sleep(300 * time.Millisecond) // three cooldowns
			before := api.calls.Load()
			rec := gwCall(gw, call[0], call[1])
			if api.calls.Load() != before {
				t.Fatal("the refused call reached the API")
			}
			if rec.Header().Get("X-Mcpx-Not-Sent") != "" {
				t.Error("the internal marker reached the client")
			}
			if s := br.State(); s == breaker.StateClosed || s == breaker.StateOpen {
				t.Fatalf("after a refused call the breaker is %v, want half-open (the probe slot must be free)", s)
			}
			api.status.Store(0)
			if rec := gwCall(gw, "getThing", `{"id":"ok"}`); rec.Code != http.StatusOK {
				t.Fatalf("the next real call was not admitted as the probe: %d %s", rec.Code, rec.Body.String())
			}
			if br.State() != breaker.StateClosed {
				t.Errorf("after a successful probe the breaker is %v, want closed", br.State())
			}
		})
	}
}

// Only the in-process openapi server is believed: an http backend that sends
// the marker on a 503 still counts as a failure.
func TestNotSentMarkerFromAnHTTPBackendIsIgnored(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Mcpx-Not-Sent", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(be.Close)
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2, Cooldown: time.Minute}, true)
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: be.URL, Transport: "http"}}}
	al, _ := audit.New(config.AuditConfig{})
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		rec := gwCall(gw, "x", `{}`)
		if rec.Header().Get("X-Mcpx-Not-Sent") != "" {
			t.Error("the marker reached the client")
		}
	}
	if bm.Get("up").State() != breaker.StateOpen {
		t.Errorf("breaker %v, want open: the backend's own marker must not hide failures", bm.Get("up").State())
	}
}
