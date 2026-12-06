package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/metrics"
)

func scrape(t *testing.T, mc *metrics.Collector) string {
	t.Helper()
	w := httptest.NewRecorder()
	mc.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return w.Body.String()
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
	if n := strings.Count(body, "mcpx_requests_total{"); n > 2 {
		t.Fatalf("series = %d, want 2", n)
	}
	if !strings.Contains(body, `server="fs",method="tools/call"`) {
		t.Fatalf("configured server/known method lost:\n%s", body)
	}
	if !strings.Contains(body, `server="unknown",method="POST"`) {
		t.Fatalf("unknown values should fold to unknown/HTTP method:\n%s", body)
	}
}
