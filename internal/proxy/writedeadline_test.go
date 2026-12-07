package proxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// deadlineGateway builds a gateway over the given servers.
func deadlineGateway(t *testing.T, insp *config.InspectionConfig, servers ...config.ServerConfig) *proxy.Gateway {
	t.Helper()
	cfg := &config.Config{Servers: servers, Inspection: insp}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	sm := stdio.NewManager()
	t.Cleanup(sm.CloseAll)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), nil, sm, metrics.New(), nil)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	return gw
}

func stdioHelperServer(t *testing.T, name string, timeout time.Duration) config.ServerConfig {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return config.ServerConfig{
		Name: name, Transport: "stdio", Command: exe,
		Env:            map[string]string{"MCPX_STDIO_HELPER": "1"},
		RequestTimeout: config.Duration(timeout),
	}
}

// slowHTTPBackend answers every request with a JSON-RPC result after delay.
func slowHTTPBackend(t *testing.T, delay time.Duration) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"slept":true}}`)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// serveWithWriteTimeout runs gw on a real HTTP server whose WriteTimeout is
// wt, the way cmd/mcpx runs it with 60s.
func serveWithWriteTimeout(t *testing.T, gw http.Handler, wt time.Duration) string {
	t.Helper()
	ts := httptest.NewUnstartedServer(gw)
	ts.Config.WriteTimeout = wt
	ts.Start()
	t.Cleanup(ts.Close)
	return ts.URL
}

// postJSON returns the status and body of a POST that accepts JSON only.
func postJSON(t *testing.T, url, body string) (int, string, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

// #181: the server's write timeout started when the request arrived, so a
// reply that took longer than it was dropped: the client got an empty reply
// although request_timeout allowed the wait. The server here has a 300ms
// write timeout standing in for the real 60s, and the backends take 900ms.
func TestSlowReplyOutlivesServerWriteTimeout(t *testing.T) {
	const writeTimeout, replyAfter = 300 * time.Millisecond, 900 * time.Millisecond
	backend := slowHTTPBackend(t, replyAfter)
	gw := deadlineGateway(t, nil,
		stdioHelperServer(t, "local", 10*time.Second),
		config.ServerConfig{Name: "remote", Transport: "http", URL: backend.URL, RequestTimeout: config.Duration(10 * time.Second)},
	)
	url := serveWithWriteTimeout(t, gw, writeTimeout)

	for _, tc := range []struct{ name, path, body, want string }{
		{"stdio", "/mcp/local/", `{"jsonrpc":"2.0","id":7,"method":"test/sleep","params":900}`, `"slept":900`},
		{"http", "/mcp/remote/", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"slow"}}`, `"slept":true`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			status, body, err := postJSON(t, url+tc.path, tc.body)
			if err != nil {
				t.Fatalf("reply after %v was dropped: %v", time.Since(start).Round(time.Millisecond), err)
			}
			if status != http.StatusOK || !strings.Contains(body, tc.want) {
				t.Fatalf("status %d, body %q", status, body)
			}
			if d := time.Since(start); d < replyAfter {
				t.Fatalf("reply came after %v, the backend should take %v", d, replyAfter)
			}
		})
	}
}

// request_timeout still ends the wait: a stdio call with no reply in that
// time is answered with a 502 JSON-RPC error, not held until the write
// deadline. The server would reply after 3s, 15 times the 200ms timeout.
func TestSlowReplyPastRequestTimeoutFails(t *testing.T) {
	gw := deadlineGateway(t, nil, stdioHelperServer(t, "local", 200*time.Millisecond))
	url := serveWithWriteTimeout(t, gw, 60*time.Second)
	start := time.Now()
	status, body, err := postJSON(t, url+"/mcp/local/", `{"jsonrpc":"2.0","id":7,"method":"test/sleep","params":3000}`)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusBadGateway || !strings.Contains(body, `"error"`) || !strings.Contains(body, `"id":7`) {
		t.Fatalf("status %d, body %q, want a 502 JSON-RPC error", status, body)
	}
	d := time.Since(start)
	t.Logf("answered after %v", d.Round(time.Millisecond))
	if d >= 3*time.Second {
		t.Fatalf("answered after %v: request_timeout did not end the wait", d)
	}
}

// deadlineRecorder is a ResponseWriter that records SetWriteDeadline calls,
// which is how http.ResponseController reaches it.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	mu    sync.Mutex
	calls []time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, t)
	return nil
}

// serveRecorded sends one request through gw as if it came in on a server
// with the given write timeout, and returns the deadlines the gateway set.
func serveRecorded(t *testing.T, gw http.Handler, serverWriteTimeout time.Duration, withServer bool, path, accept, body string) ([]time.Time, *httptest.ResponseRecorder) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Accept", accept)
	if withServer {
		r = r.WithContext(context.WithValue(r.Context(), http.ServerContextKey, &http.Server{WriteTimeout: serverWriteTimeout}))
	}
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	gw.ServeHTTP(w, r)
	return w.calls, w.ResponseRecorder
}

const (
	listBody  = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	maxConfig = config.Duration(1<<63 - 1)
)

// The write deadline moves only when a request's own time budget
// (request_timeout plus the 30s to write the reply) is longer than the
// server's write timeout. In every other case the server's deadline stays.
func TestWriteDeadlineFollowsRequestTimeout(t *testing.T) {
	backend := slowHTTPBackend(t, 0)
	httpServer := func(name string, d time.Duration) config.ServerConfig {
		return config.ServerConfig{Name: name, Transport: "http", URL: backend.URL, RequestTimeout: config.Duration(d)}
	}
	huge := stdioHelperServer(t, "s-huge", 0)
	huge.RequestTimeout = maxConfig
	gw := deadlineGateway(t, nil,
		stdioHelperServer(t, "s-default", 0),
		stdioHelperServer(t, "s-10s", 10*time.Second),
		stdioHelperServer(t, "s-90s", 90*time.Second),
		huge,
		httpServer("h-default", 0),
		httpServer("h-90s", 90*time.Second),
		config.ServerConfig{Name: "h-denied", Transport: "http", URL: backend.URL, RequestTimeout: config.Duration(90 * time.Second),
			Policy: &config.Policy{DenyTools: []string{"x"}}},
	)
	const json, sse = "application/json", "application/json, text/event-stream"
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`

	tests := []struct {
		name       string
		server     time.Duration // the HTTP server's WriteTimeout
		withServer bool
		path       string
		accept     string
		body       string
		want       time.Duration // 0: deadline untouched; -1: cleared; else set to now+want
		status     int           // expected HTTP status, 200 when 0
	}{
		{"stdio default 30s fits in 60s", 60 * time.Second, true, "/mcp/s-default/", json, listBody, 0, 0},
		{"stdio 10s fits in 60s", 60 * time.Second, true, "/mcp/s-10s/", json, listBody, 0, 0},
		{"stdio 90s needs 120s", 60 * time.Second, true, "/mcp/s-90s/", json, listBody, 120 * time.Second, 0},
		{"stdio 90s, client accepts SSE", 60 * time.Second, true, "/mcp/s-90s/", sse, listBody, 120 * time.Second, 0},
		{"stdio 90s fits in a 5m server timeout", 5 * time.Minute, true, "/mcp/s-90s/", json, listBody, 0, 0},
		{"stdio default against a 20s server timeout", 20 * time.Second, true, "/mcp/s-default/", json, listBody, 60 * time.Second, 0},
		{"server without a write timeout", 0, true, "/mcp/s-90s/", json, listBody, 0, 0},
		{"no server in the request context", 0, false, "/mcp/s-90s/", json, listBody, 0, 0},
		{"largest possible request_timeout", 60 * time.Second, true, "/mcp/s-huge/", json, listBody, 1<<63 - 1, 0},
		{"http default fits in 60s", 60 * time.Second, true, "/mcp/h-default/", json, listBody, 0, 0},
		{"http 90s needs 120s", 60 * time.Second, true, "/mcp/h-90s/", json, listBody, 120 * time.Second, 0},
		{"http stream stays without a deadline", 60 * time.Second, true, "/mcp/h-90s/", sse, listBody, -1, 0},
		{"unknown server", 60 * time.Second, true, "/mcp/nope/", json, listBody, 0, http.StatusNotFound},
		{"denied by policy", 60 * time.Second, true, "/mcp/h-denied/", json, call, 0, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := time.Now()
			calls, rec := serveRecorded(t, gw, tt.server, tt.withServer, tt.path, tt.accept, tt.body)
			after := time.Now()
			if want := max(tt.status, http.StatusOK); rec.Code != want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, want, rec.Body.String())
			}
			if len(calls) == 0 {
				if tt.want != 0 {
					t.Fatalf("deadline was not touched, want %v", tt.want)
				}
				return
			}
			got := calls[len(calls)-1]
			switch {
			case tt.want == 0:
				t.Fatalf("deadline set to now+%v, want it untouched", got.Sub(before).Round(time.Second))
			case tt.want == -1:
				if !got.IsZero() {
					t.Fatalf("deadline = now+%v, want none", got.Sub(before).Round(time.Second))
				}
			case tt.want == 1<<63-1:
				// Capped, not wrapped around into the past.
				if got.Before(before.Add(200 * 365 * 24 * time.Hour)) {
					t.Fatalf("deadline = %v, want centuries away", got)
				}
			case got.Before(before.Add(tt.want)) || got.After(after.Add(tt.want)):
				t.Fatalf("deadline = now+%v, want now+%v", got.Sub(before).Round(time.Millisecond), tt.want)
			}
		})
	}
}

// The gateway reads some replies whole before it writes anything, for up to
// inspection.tools_list_timeout after the headers arrive: tools/list with
// list filtering (or pinning), and tools/call with inspection.tool_results.
// That wait counts too, but only for those requests and never for stdio,
// where the reply is already complete when Call returns.
func TestWriteDeadlineCountsInspectionRead(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), `"tools/list"`) {
			io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"tools":[]}}`)
			return
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"ok"}]}}`)
	}))
	t.Cleanup(backend.Close)
	const callBody = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"x"}}`
	const listBody = `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`
	filter := &config.InspectionConfig{FilterToolsList: true, ToolsListTimeout: config.Duration(45 * time.Second)}
	results := &config.InspectionConfig{ToolResults: "warn", ToolsListTimeout: config.Duration(45 * time.Second)}
	// 20s request_timeout + 45s tools_list_timeout + 30s to write.
	const inspected = 95 * time.Second

	for _, tt := range []struct {
		name string
		insp *config.InspectionConfig
		path string
		body string
		want time.Duration // 0: 20s + 30s fits in 60s, deadline untouched
	}{
		{"http tools/list with list filtering", filter, "/mcp/h/", listBody, inspected},
		{"http tools/call with tool_results", results, "/mcp/h/", callBody, inspected},
		{"http tools/call with list filtering only", filter, "/mcp/h/", callBody, 0},
		{"http tools/list with tool_results only", results, "/mcp/h/", listBody, 0},
		// Default request_timeout 30s + default tools_list_timeout 30s + 30s.
		{"http tools/list with list filtering, all defaults", &config.InspectionConfig{FilterToolsList: true}, "/mcp/hd/", listBody, 90 * time.Second},
		{"stdio tools/list with list filtering", filter, "/mcp/s/", listBody, 0},
		{"stdio tools/call with tool_results", results, "/mcp/s/", callBody, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gw := deadlineGateway(t, tt.insp,
				config.ServerConfig{Name: "h", Transport: "http", URL: backend.URL, RequestTimeout: config.Duration(20 * time.Second)},
				config.ServerConfig{Name: "hd", Transport: "http", URL: backend.URL},
				stdioHelperServer(t, "s", 20*time.Second))
			before := time.Now()
			calls, rec := serveRecorded(t, gw, 60*time.Second, true, tt.path, "application/json", tt.body)
			after := time.Now()
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			if tt.want == 0 {
				if len(calls) != 0 {
					t.Fatalf("deadline set to now+%v, want it untouched", calls[0].Sub(before).Round(time.Second))
				}
				return
			}
			if len(calls) != 1 {
				t.Fatalf("deadline set %d times, want once", len(calls))
			}
			if got := calls[0]; got.Before(before.Add(tt.want)) || got.After(after.Add(tt.want)) {
				t.Fatalf("deadline = now+%v, want now+%v", got.Sub(before).Round(time.Millisecond), tt.want)
			}
		})
	}
}

// A request for a cacheable tool can wait for another request's reply to the
// same call. When that one brings nothing to share, the waiter calls the
// backend itself, and its time budget must start again from there.
func TestWriteDeadlineRestartsAfterCacheWait(t *testing.T) {
	up := newCountingUpstream(t, okResult("hello"))
	gw, cs := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
	key := cache.Key("up", "search", "", map[string]any{"q": "go"})
	if lead, _ := cs.Lead(context.Background(), key); !lead {
		t.Fatal("test should own the in-flight fetch")
	}

	const waited = 200 * time.Millisecond
	type result struct {
		calls []time.Time
		code  int
	}
	done := make(chan result, 1)
	go func() {
		// Default request_timeout: 30s + 30s to write, against a 20s server.
		calls, rec := serveRecorded(t, gw, 20*time.Second, true, "/mcp/up/", "application/json",
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"go"}}}`)
		done <- result{calls, rec.Code}
	}()
	time.Sleep(waited)
	cs.Release(key, nil) // nothing cacheable came back
	res := <-done

	if res.code != http.StatusOK || up.calls.Load() != 1 {
		t.Fatalf("status %d, upstream calls %d", res.code, up.calls.Load())
	}
	if len(res.calls) != 2 {
		t.Fatalf("deadline set %d times, want 2 (before the wait and before the backend call)", len(res.calls))
	}
	if gain := res.calls[1].Sub(res.calls[0]); gain < waited/2 {
		t.Fatalf("second deadline is only %v after the first, want about %v", gain, waited)
	}
}
