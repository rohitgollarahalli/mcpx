package proxy_test

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// partsUpstream answers every call with body, split in two writes with a
// flush and a pause in between. withLength sets Content-Length; without it
// the reply goes out chunked.
func partsUpstream(t *testing.T, contentType, body string, pause time.Duration, withLength bool) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", contentType)
		if withLength {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		half := len(body) / 2
		_, _ = w.Write([]byte(body[:half]))
		w.(http.Flusher).Flush()
		time.Sleep(pause)
		_, _ = w.Write([]byte(body[half:]))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// bigResult is a successful tools/call result of about n bytes.
func bigResult(n int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":%q}]}}`, strings.Repeat("a", n))
}

// A JSON reply whose body arrives in parts further apart than the proxy's
// 100ms flush interval is still cached (#227).
func TestGateway_CachesJSONReplyThatArrivesInParts(t *testing.T) {
	body := bigResult(2048)
	up, calls := partsUpstream(t, "application/json", body, 300*time.Millisecond, true)
	gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})

	first := callTool(t, gw, "1", "search", `{"q":"go"}`, "")
	if got := cacheStatus(first); got != "miss" {
		t.Fatalf("first call cache status = %q, want miss", got)
	}
	if !strings.Contains(first.Body.String(), strings.Repeat("a", 2048)) {
		t.Fatalf("first reply did not reach the client intact: %d bytes", first.Body.Len())
	}
	for i := 2; i <= 3; i++ {
		rec := callTool(t, gw, strconv.Itoa(i), "search", `{"q":"go"}`, "")
		if got := cacheStatus(rec); got != "hit" {
			t.Fatalf("call %d cache status = %q, want hit", i, got)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("upstream received %d calls, want 1", n)
	}
}

// A JSON reply without Content-Length (chunked) is cached too: the reverse
// proxy flushes after every write of such a body (#227).
func TestGateway_CachesChunkedJSONReply(t *testing.T) {
	body := bigResult(2048)
	up, calls := partsUpstream(t, "application/json; charset=utf-8", body, 10*time.Millisecond, false)
	gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})

	first := callTool(t, gw, "1", "search", `{"q":"go"}`, "")
	if got := cacheStatus(first); got != "miss" {
		t.Fatalf("first call cache status = %q, want miss", got)
	}
	if got := cacheStatus(callTool(t, gw, "2", "search", `{"q":"go"}`, "")); got != "hit" {
		t.Fatalf("second call cache status = %q, want hit", got)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("upstream received %d calls, want 1", n)
	}
}

// A reply that is not plain JSON keeps streaming across flushes: the client
// gets the first part while the backend still holds the rest.
func TestGateway_NonJSONReplyStillStreamsAcrossFlushes(t *testing.T) {
	for _, ct := range []string{"application/json-seq", "application/x-ndjson", ""} {
		t.Run("ct="+ct, func(t *testing.T) {
			release := make(chan struct{})
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if ct != "" {
					w.Header().Set("Content-Type", ct)
				} else {
					w.Header()["Content-Type"] = nil // no sniffing either
				}
				_, _ = w.Write([]byte("{\"part\":1}\n"))
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-time.After(10 * time.Second):
				}
				_, _ = w.Write([]byte("{\"part\":2}\n"))
			}))
			t.Cleanup(up.Close)
			defer close(release)
			gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
			front := httptest.NewServer(gw)
			t.Cleanup(front.Close)

			req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}`
			// The request runs in a goroutine: a gateway that holds the
			// reply holds its status line too, so http.Post itself blocks.
			line := make(chan string, 1)
			go func() {
				resp, err := http.Post(front.URL+"/mcp/up/", "application/json", strings.NewReader(req))
				if err != nil {
					line <- "post: " + err.Error()
					return
				}
				defer resp.Body.Close()
				s, _ := bufio.NewReader(resp.Body).ReadString('\n')
				line <- s
			}()
			select {
			case got := <-line:
				if got != "{\"part\":1}\n" {
					t.Fatalf("first part = %q", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("first part did not reach the client while the backend held the rest")
			}
		})
	}
}
