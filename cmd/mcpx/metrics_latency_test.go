package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// Ignore uptime and other metrics that can change between scrapes.
func latencySamples(t *testing.T, h http.Handler, server string) string {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", w.Code)
	}
	var samples []string
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if strings.HasPrefix(line, "mcpx_request_duration_ms_") &&
			(server == "" || strings.Contains(line, fmt.Sprintf("{server=%q,", server)) || strings.Contains(line, fmt.Sprintf("{server=%q}", server))) {
			samples = append(samples, line)
		}
	}
	return strings.Join(samples, "\n")
}

func assertZeroLatency(t *testing.T, h http.Handler, server string) {
	t.Helper()
	var want []string
	for _, bound := range []string{"1", "5", "10", "25", "50", "100", "250", "500", "1000", "5000", "10000", "+Inf"} {
		want = append(want, fmt.Sprintf("mcpx_request_duration_ms_bucket{server=%q,le=%q} 0", server, bound))
	}
	want = append(want, fmt.Sprintf("mcpx_request_duration_ms_sum{server=%q} 0.000", server),
		fmt.Sprintf("mcpx_request_duration_ms_count{server=%q} 0", server))
	if got := latencySamples(t, h, server); got != strings.Join(want, "\n") {
		t.Fatalf("%s: want complete zero histogram, got:\n%s", server, got)
	}
}

func TestLatencyHistogramStartupAndReload(t *testing.T) {
	var calls atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	t.Cleanup(backend.Close)
	const header = "listen: 127.0.0.1:8080\nauth:\n  enabled: false\nservers:\n"
	server := func(name string) string {
		return fmt.Sprintf("  - name: %s\n    transport: http\n    url: %s\n", name, backend.URL)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, header+server("a"))
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rl := newTestReloader(t, cfg)
	assertZeroLatency(t, rl.handler, "a")
	if calls.Load() != 0 {
		t.Fatal("startup histogram required backend traffic")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://localhost/mcp/a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	r.Header.Set("Content-Type", "application/json")
	rl.handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("forwarded request: status %d, backend calls %d", w.Code, calls.Load())
	}
	before := latencySamples(t, rl.handler, "a")
	if !strings.Contains(before, `mcpx_request_duration_ms_count{server="a"} 1`) {
		t.Fatalf("forwarded request missing from histogram:\n%s", before)
	}
	// Repeated reloads, removal and re-addition must preserve observations.
	for _, names := range []string{server("a") + server("b"), server("a") + server("b"), server("b"), server("a") + server("b")} {
		writeConfig(t, path, header+names)
		if err := rl.loadAndApply(path); err != nil {
			t.Fatal(err)
		}
		if got := latencySamples(t, rl.handler, "a"); got != before {
			t.Fatalf("reload changed existing histogram:\n%s\nwant:\n%s", got, before)
		}
		assertZeroLatency(t, rl.handler, "b")
	}
}

func TestLatencyHistogramRejectedReloadUnchanged(t *testing.T) {
	const header = "listen: 127.0.0.1:8080\nauth:\n  enabled: false\nservers:\n"
	const oldServer = "  - name: a\n    url: http://127.0.0.1:1/mcp\n"
	const addedServer = "  - name: added\n    url: http://127.0.0.1:1/mcp\n"
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, header+oldServer)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rl := newTestReloader(t, cfg)
	// Seed a deterministic observation to catch resets as well as new series.
	rl.mc.RecordRequest("a", "tools/call", 200, 800*time.Millisecond)
	before := latencySamples(t, rl.handler, "")
	for _, body := range []string{"listen: [unclosed\n", header + oldServer + addedServer + "unknown_key: true\n"} {
		writeConfig(t, path, body)
		if err := rl.loadAndApply(path); err == nil {
			t.Fatal("invalid config was accepted")
		}
		if got := latencySamples(t, rl.handler, ""); got != before {
			t.Fatalf("invalid config changed histogram samples:\n%s", got)
		}
	}
	bad := unbuildableConfig(t, path, header+oldServer+addedServer)
	if err := rl.apply(bad); err == nil {
		t.Fatal("unbuildable gateway was accepted")
	}
	if got := latencySamples(t, rl.handler, ""); got != before {
		t.Fatalf("failed gateway build changed histogram samples:\n%s", got)
	}
}
