package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/breaker"
	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

type panicBody struct{ n int }

func (b *panicBody) Read(p []byte) (int, error) {
	if b.n == 0 {
		b.n++
		return copy(p, `{"jsonrpc":"2.0","id":1,`), nil
	}
	panic("a bug, not an abort")
}
func (b *panicBody) Close() error { return nil }

type panicRoundTripper struct{}

func (panicRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: &panicBody{}, ContentLength: -1, Request: r}, nil
}

// serveHeld recovers http.ErrAbortHandler only: any other panic while a reply
// is held is a bug and must reach the server, not become a 502 or a breaker
// failure.
func TestServeHeldOnlyRecoversErrAbortHandler(t *testing.T) {
	cfg := &config.Config{Servers: []config.ServerConfig{{
		Name: "up", URL: "http://127.0.0.1:1", Transport: "http", RequestTimeout: config.Duration(2 * time.Second),
		Cache: &config.ServerCacheConfig{Tools: map[string]config.CacheRule{"search": {}}},
	}}}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 1, Cooldown: time.Minute}, true)
	gw, err := New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), metrics.New(), cache.New(cache.Config{}, true))
	if err != nil {
		t.Fatal(err)
	}
	gw.servers["up"].Proxy.Transport = panicRoundTripper{}
	seen := make(chan any, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			got := recover()
			seen <- got
			if got != nil {
				panic(http.ErrAbortHandler) // keep the test server quiet
			}
		}()
		gw.ServeHTTP(w, r)
	}))
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/mcp/up", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"p"}}}`))
	if err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Errorf("client got a reply (%d %q) from a handler that hit a bug", resp.StatusCode, b)
	}
	if got := <-seen; got != "a bug, not an abort" {
		t.Errorf("panic value seen above the gateway: %v", got)
	}
	if st := bm.Get("up").State(); st != breaker.StateClosed {
		t.Errorf("a gateway bug was counted against the backend: circuit %v", st)
	}
}
