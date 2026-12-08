package proxy_test

import (
	"fmt"
	"io"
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

const breakerCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`

// cooldownGateway serves cfg's servers on a real listener with a circuit
// breaker that opens after two failures and probes again after cooldown.
func cooldownGateway(t *testing.T, cfg *config.Config, cooldown time.Duration) string {
	t.Helper()
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2, Cooldown: cooldown}, true)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(gw)
	t.Cleanup(front.Close)
	return front.URL
}

func httpServerConfig(url string, timeout time.Duration) *config.Config {
	return &config.Config{Servers: []config.ServerConfig{{
		Name: "h", Transport: "http", URL: url, RequestTimeout: config.Duration(timeout),
	}}}
}

// A reply with a 5xx status whose body then stalls is one failed request and
// counts as one failure: the status is counted when the headers arrive, and
// the body timeout must not count it again. With a threshold of two, one such
// request must leave the circuit closed.
func TestServerErrorWithStalledBodyCountsOnce(t *testing.T) {
	var stall atomic.Bool
	stall.Store(true)
	stop := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if !stall.Load() {
			io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `{"error":`)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); be.Close() })
	front := cooldownGateway(t, httpServerConfig(be.URL, 300*time.Millisecond), time.Minute)

	a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
	if a.err == nil || a.status != http.StatusInternalServerError {
		// The status went out; the body never finishes, so the reply is cut.
		t.Fatalf("stalled 500: status %d, err %v, body %q", a.status, a.err, a.raw)
	}
	stall.Store(false)
	if status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); status != http.StatusOK {
		t.Fatalf("one failed request opened a circuit with failure_threshold 2: next request got %d %s", status, raw)
	}
}

// A reply cut because it grew past limits.max_response_bytes is a backend
// failure, and no success is counted for it: a backend whose replies are
// always too large opens the circuit.
func TestRepliesCutForSizeOpenTheCircuit(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.(http.Flusher).Flush() // chunked: the length is not known up front
		io.WriteString(w, strings.Repeat("x", 4096))
	}))
	t.Cleanup(be.Close)
	cfg := httpServerConfig(be.URL, 0)
	cfg.Limits = &config.LimitsConfig{MaxResponseBytes: 1024}
	front := cooldownGateway(t, cfg, time.Minute)

	var got []int
	for i := 0; i < 4; i++ {
		got = append(got, send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall).status)
	}
	if got[3] != http.StatusServiceUnavailable {
		t.Fatalf("four replies cut for size with failure_threshold 2 left the circuit closed: statuses %v", got)
	}
}

// With inspection.tool_results: warn the gateway never blocks a reply. When
// the body of a tools/call reply stalls, it passes on what arrived and then
// the failure, so the client gets a reply that is cut off, not a 502. (In
// enforce mode, and with inspection.dlp, it gets the 502.)
func TestStalledBodyInToolResultsWarnModeIsCut(t *testing.T) {
	const timeout = 300 * time.Millisecond
	backend, _ := stallingBackend(t, 0)
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`

	front, _ := timeoutGateway(t, config.ServerConfig{
		Name: "h", Transport: "http", URL: backend, RequestTimeout: config.Duration(timeout),
	}, &config.InspectionConfig{ToolResults: "warn"})
	a := send(t, http.MethodPost, front+"/mcp/h", "application/json", call)
	if a.err == nil || a.status == http.StatusBadGateway || a.took > timeout+3*time.Second {
		t.Fatalf("warn: status %d, err %v after %v, want a cut reply: %q", a.status, a.err, a.took, a.raw)
	}

	front, _ = timeoutGateway(t, config.ServerConfig{
		Name: "h", Transport: "http", URL: backend, RequestTimeout: config.Duration(timeout),
	}, &config.InspectionConfig{ToolResults: "enforce"})
	status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json", call)
	if status != http.StatusBadGateway || !strings.Contains(raw, "request_timeout") {
		t.Fatalf("enforce: status %d, want 502 naming request_timeout: %s", status, raw)
	}
}

// request_timeout is the total time the gateway waits for a reply that is not
// an event stream, not the longest pause in it. A body that keeps arriving in
// small parts, in JSON or any other type such as ndjson, is cut once the
// waits add up to the timeout. Only text/event-stream is treated as a stream.
func TestTrickledNonSSEReplyIsCutAtTotalRequestTimeout(t *testing.T) {
	const timeout = 400 * time.Millisecond
	for _, ct := range []string{"application/json", "application/x-ndjson"} {
		t.Run(ct, func(t *testing.T) {
			be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", ct)
				for i := 0; i < 12; i++ { // a part every 100ms: 1.2s in all
					fmt.Fprintf(w, `{"n":%d}`+"\n", i)
					w.(http.Flusher).Flush()
					select {
					case <-time.After(100 * time.Millisecond):
					case <-r.Context().Done():
						return
					}
				}
			}))
			t.Cleanup(be.Close)
			front, _ := timeoutGateway(t, config.ServerConfig{
				Name: "h", Transport: "http", URL: be.URL, RequestTimeout: config.Duration(timeout),
			}, nil)
			a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
			if a.err == nil || strings.Count(a.raw, "\n") == 12 {
				t.Fatalf("a reply that took 1.2s arrived whole with request_timeout %v: %q", timeout, a.raw)
			}
			if a.took < timeout || a.took > timeout+3*time.Second {
				t.Fatalf("cut after %v, want shortly after %v", a.took, timeout)
			}
		})
	}
}
