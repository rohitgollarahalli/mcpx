package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/metrics"
)

// #287: a standalone GET SSE stream lasts minutes and would land in the +Inf
// bucket of mcpx_request_duration_ms. Such streams are counted in
// mcpx_requests_total but left out of the latency histogram. A POST answered
// over SSE is a tool call whose stream ends with the response, so it is still
// observed.
func TestMetricsMiddlewareSkipsStreamsInLatency(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		contentTyp string
		status     int
		write      bool // call WriteHeader explicitly
		wantHist   bool
	}{
		{"json call", http.MethodPost, "application/json", 200, true, true},
		{"sse get", http.MethodGet, "text/event-stream", 200, true, false},
		{"sse streamed post reply", http.MethodPost, "text/event-stream", 200, true, true},
		{"sse post reply implicit header", http.MethodPost, "text/event-stream; charset=utf-8", 200, false, true},
		{"sse with charset", http.MethodGet, "text/event-stream; charset=utf-8", 200, true, false},
		{"sse upper case", http.MethodGet, "Text/Event-Stream", 200, true, false},
		{"sse implicit header", http.MethodGet, "text/event-stream", 200, false, false},
		{"202 accepted notification", http.MethodPost, "", 202, true, true},
		{"error with json", http.MethodPost, "application/json", 502, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mc := metrics.New()
			h := metricsMiddleware(mc, map[string]bool{"fs": true}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tt.contentTyp != "" {
					w.Header().Set("Content-Type", tt.contentTyp)
				}
				if tt.write {
					w.WriteHeader(tt.status)
				}
				_, _ = w.Write([]byte("data: x\n\n"))
			}))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tt.method, "/mcp/fs", nil))

			body := scrape(t, mc)
			hist := strings.Contains(body, `mcpx_request_duration_ms_count{server="fs"} 1`)
			if hist != tt.wantHist {
				t.Errorf("histogram observed = %v, want %v:\n%s", hist, tt.wantHist, body)
			}
			if !strings.Contains(body, `mcpx_requests_total{server="fs"`) {
				t.Errorf("request counter lost:\n%s", body)
			}
		})
	}
}

// A non-stream call keeps its status label.
func TestMetricsMiddlewareJSONStatusLabel(t *testing.T) {
	mc := metrics.New()
	h := metricsMiddleware(mc, map[string]bool{"fs": true}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp/fs", nil))
	if body := scrape(t, mc); !strings.Contains(body, `status_code="5xx"`) {
		t.Errorf("status label lost:\n%s", body)
	}
}

// The wrapper must keep flushing and unwrapping for SSE.
func TestMetricsMiddlewareStreamStillFlushes(t *testing.T) {
	mc := metrics.New()
	rec := httptest.NewRecorder()
	h := metricsMiddleware(mc, map[string]bool{"fs": true}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: first\n\n"))
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush through wrapper: %v", err)
		}
		if rec.Flushed != true {
			t.Errorf("flush did not reach the underlying writer")
		}
	}))
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp/fs", nil))
}
