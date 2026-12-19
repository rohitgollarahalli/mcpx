package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/breaker"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

func scrape(t *testing.T, mc *metrics.Collector) string {
	t.Helper()
	w := httptest.NewRecorder()
	mc.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return w.Body.String()
}

// #295: the gateway rewrites the path before returning to the metrics
// middleware, so a handler that leaves the path alone cannot catch this bug.
func TestMetricsForwardedRequestServerLabel(t *testing.T) {
	seenPath := make(chan string, 1)
	const reply = `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(reply))
	}))
	t.Cleanup(backend.Close)
	h, _ := testHandler(t, &config.Config{
		Listen:  "127.0.0.1:8080",
		Servers: []config.ServerConfig{{Name: "a", Transport: "http", URL: backend.URL}},
	})
	r := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/a",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != reply {
		t.Fatalf("forwarded response = %d %s, want 200 %s", w.Code, w.Body.String(), reply)
	}
	select {
	case path := <-seenPath:
		if path != "/" {
			t.Fatalf("backend path = %q, want /", path)
		}
	default:
		t.Fatal("request did not reach the backend")
	}

	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`mcpx_requests_total{server="a",method="POST",status_code="2xx"} 1` + "\n",
		`mcpx_request_duration_ms_bucket{server="a",le="+Inf"} 1` + "\n",
		`mcpx_request_duration_ms_count{server="a"} 1` + "\n",
		`mcpx_request_duration_ms_sum{server="a"} `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", strings.TrimSpace(want))
		}
	}
	if strings.Contains(body, `server="unknown"`) {
		t.Error("forwarded request recorded under server=unknown")
	}
	if t.Failed() {
		t.Logf("metrics:\n%s", body)
	}
}

func TestMetricsBackendErrorsAndOpenCircuitShareServerLabel(t *testing.T) {
	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(backend.Close)
	mc := metrics.New()
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2}, true)
	h, al := buildHandler(&config.Config{
		Listen:  "127.0.0.1:8080",
		Servers: []config.ServerConfig{{Name: "a", Transport: "http", URL: backend.URL}},
	}, mc, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), nil)
	t.Cleanup(func() { _ = al.Close() })
	for i, status := range []int{http.StatusInternalServerError, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		r := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/a",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("request %d status = %d, want %d: %s", i+1, w.Code, status, w.Body.String())
		}
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("backend requests = %d, want 2; open circuit must reject locally", got)
	}
	body := scrape(t, mc)
	for _, want := range []string{
		`mcpx_requests_total{server="a",method="POST",status_code="5xx"} 3` + "\n",
		`mcpx_request_duration_ms_count{server="a"} 3` + "\n",
		`mcpx_request_duration_ms_bucket{server="a",le="+Inf"} 3` + "\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", strings.TrimSpace(want), body)
		}
	}
	if strings.Contains(body, `server="unknown"`) {
		t.Errorf("backend errors and circuit rejection must share server=a:\n%s", body)
	}
}

func TestMetricsGatewayRejectionServerLabels(t *testing.T) {
	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(backend.Close)
	for _, tt := range []struct {
		name, method, path, server string
		status                     int
	}{
		{"unknown server", http.MethodPost, "/mcp/client-chosen", "unknown", http.StatusNotFound},
		{"unknown server subpath", http.MethodPost, "/mcp/another-client-choice/x", "unknown", http.StatusNotFound},
		{"known server rejected method", http.MethodPut, "/mcp/a", "a", http.StatusMethodNotAllowed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, mc := testHandler(t, &config.Config{
				Listen:  "127.0.0.1:8080",
				Servers: []config.ServerConfig{{Name: "a", Transport: "http", URL: backend.URL}},
			})
			r := httptest.NewRequest(tt.method, "http://localhost"+tt.path, nil)
			r.Header.Set("X-MCP-Method", "client/chosen")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.status, w.Body.String())
			}
			body := scrape(t, mc)
			for _, want := range []string{
				fmt.Sprintf("mcpx_requests_total{server=%q,method=%q,status_code=\"4xx\"} 1\n", tt.server, tt.method),
				fmt.Sprintf("mcpx_request_duration_ms_count{server=%q} 1\n", tt.server),
			} {
				if !strings.Contains(body, want) {
					t.Errorf("metrics missing %q:\n%s", strings.TrimSpace(want), body)
				}
			}
			if strings.Contains(body, "client-chosen") || strings.Contains(body, "another-client-choice") || strings.Contains(body, "client/chosen") {
				t.Errorf("client-chosen labels leaked into metrics:\n%s", body)
			}
		})
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("backend requests = %d, want 0 for gateway rejections", got)
	}
}

func TestMetricsMiddlewareLabelsBounded(t *testing.T) {
	mc := metrics.New()
	configured := map[string]bool{"fs": true}
	h := metricsMiddleware(mc, configured, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	for i := 0; i < 500; i++ {
		r := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/mcp/junk-%d/x", i), nil)
		r.Header.Set("X-MCP-Method", fmt.Sprintf("evil/%d", i))
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	r := httptest.NewRequest(http.MethodPost, "/mcp/fs", nil)
	r.Header.Set("X-MCP-Method", "tools/call")
	h.ServeHTTP(httptest.NewRecorder(), r)

	body := scrape(t, mc)
	if strings.Contains(body, "junk-") || strings.Contains(body, "evil/") {
		t.Fatalf("client-chosen label leaked into metrics:\n%s", body)
	}
	if n := strings.Count(body, "mcpx_requests_total{"); n != 2 {
		t.Fatalf("series = %d, want 2", n)
	}
	if !strings.Contains(body, `server="fs",method="tools/call"`) {
		t.Fatalf("configured server/known method lost:\n%s", body)
	}
	if !strings.Contains(body, `server="unknown",method="POST"`) {
		t.Fatalf("unknown values should fold to unknown/HTTP method:\n%s", body)
	}
}

func TestMetricLabelHelpers(t *testing.T) {
	cfg := map[string]bool{"fs": true}
	for path, want := range map[string]string{"/mcp/fs": "fs", "/mcp/fs/x": "fs", "/mcp/": "unknown", "/mcp": "unknown", "/mcp/FS": "unknown", "/health": "unknown"} {
		if got := metricServer(cfg, path); got != want {
			t.Errorf("metricServer(%q) = %q, want %q", path, got, want)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/mcp/fs", nil)
	r.Header.Set("X-MCP-Method", "tasks/get")
	if got := metricMethod(r, true); got != "tasks/get" {
		t.Errorf("tasks/get = %q", got)
	}
	if got := metricMethod(r, false); got != "POST" {
		t.Errorf("refused path must ignore the header, got %q", got)
	}
	r2 := httptest.NewRequest("BREW", "/mcp/fs", nil)
	if got := metricMethod(r2, true); got != "OTHER" {
		t.Errorf("odd HTTP method = %q", got)
	}
}

func TestMetricMethodMcpMethodHeader(t *testing.T) {
	for _, tt := range []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{"Mcp-Method known", map[string]string{"Mcp-Method": "tools/list"}, "tools/list"},
		{"Mcp-Method unknown falls back to HTTP method", map[string]string{"Mcp-Method": "evil/1"}, "POST"},
		{"X-MCP-Method still works", map[string]string{"X-MCP-Method": "tools/list"}, "tools/list"},
		{"Mcp-Method wins over X-MCP-Method", map[string]string{"Mcp-Method": "tools/call", "X-MCP-Method": "tools/list"}, "tools/call"},
		{"unknown Mcp-Method does not fall through to X-MCP-Method", map[string]string{"Mcp-Method": "evil/1", "X-MCP-Method": "tools/list"}, "POST"},
		{"no header", nil, "POST"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/mcp/fs", nil)
			for k, v := range tt.headers {
				r.Header.Set(k, v)
			}
			if got := metricMethod(r, true); got != tt.want {
				t.Errorf("metricMethod = %q, want %q", got, tt.want)
			}
			// Refusals happen before auth: the header must never set the label there.
			if got := metricMethod(r, false); got != "POST" {
				t.Errorf("refused path must ignore the headers, got %q", got)
			}
		})
	}
}

func TestMetricsMiddlewareMcpMethodLabel(t *testing.T) {
	mc := metrics.New()
	h := metricsMiddleware(mc, map[string]bool{"fs": true}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(http.MethodPost, "/mcp/fs", nil)
	r.Header.Set("Mcp-Method", "tools/list")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if body := scrape(t, mc); !strings.Contains(body, `server="fs",method="tools/list"`) {
		t.Fatalf("Mcp-Method not used as the method label:\n%s", body)
	}
}
