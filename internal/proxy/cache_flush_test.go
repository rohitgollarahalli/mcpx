package proxy_test

import (
	"bufio"
	"fmt"
	"io"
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

// A reply that is not held (not plain JSON, or past max) streams across
// flushes: the client gets the first part while the backend still holds the
// rest.
func TestGateway_ReplyThatIsNotHeldStreamsAcrossFlushes(t *testing.T) {
	// A plain JSON reply streams too once it is past cache.max_body_bytes.
	overMax := `{"part":1,"pad":"` + strings.Repeat("p", 600) + "\"}\n"
	for _, tc := range []struct {
		ct, first string
		max       int
	}{
		{"application/json-seq", "{\"part\":1}\n", 0},
		{"application/x-ndjson", "{\"part\":1}\n", 0},
		{"", "{\"part\":1}\n", 0},
		{"application/json", overMax, 512},
	} {
		ct := tc.ct
		t.Run("ct="+ct, func(t *testing.T) {
			release := make(chan struct{})
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if ct != "" {
					w.Header().Set("Content-Type", ct)
				} else {
					w.Header()["Content-Type"] = nil // no sniffing either
				}
				_, _ = w.Write([]byte(tc.first))
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-time.After(10 * time.Second):
				}
				_, _ = w.Write([]byte("{\"part\":2}\n"))
			}))
			t.Cleanup(up.Close)
			defer close(release)
			gw, _ := cachingGateway(t, up.URL, cache.Config{MaxBodyBytes: tc.max}, map[string]config.CacheRule{"search": {}})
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
				if got != tc.first {
					t.Fatalf("first part = %q", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("first part did not reach the client while the backend held the rest")
			}
		})
	}
}

// A JSON reply that announces trailers is not held: its trailers must reach
// the client as trailers, not be sent as headers with the held status line.
func TestGateway_JSONReplyWithTrailersKeepsThemAsTrailers(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Trailer", "X-Backend-Trailer")
		_, _ = w.Write([]byte(bigResult(64)))
		w.Header().Set("X-Backend-Trailer", "late")
	}))
	t.Cleanup(up.Close)
	gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
	front := httptest.NewServer(gw)
	t.Cleanup(front.Close)

	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}`
	resp, err := http.Post(front.URL+"/mcp/up/", "application/json", strings.NewReader(req))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	if got := resp.Header.Get("X-Backend-Trailer"); got != "" {
		t.Errorf("trailer was sent as a header: %q", got)
	}
	if got := resp.Trailer.Get("X-Backend-Trailer"); got != "late" {
		t.Errorf("trailer = %q, want late", got)
	}
}

// Whether a reply is stored follows the same media-type test as whether it
// is held: exactly application/json (any case, any parameters), or no type.
func TestGateway_CacheStoresOnlyPlainJSONTypes(t *testing.T) {
	for ct, want := range map[string]string{
		"application/json":                "hit",
		"Application/JSON; charset=utf-8": "hit",
		"application/json-seq":            "miss",
		"application/jsonl":               "miss",
	} {
		t.Run(ct, func(t *testing.T) {
			up := newCountingUpstream(t, func(n int64, _ []byte) (string, string) {
				_, body := okResult("x")(n, nil)
				return ct, body
			})
			gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
			callTool(t, gw, "1", "search", `{}`, "")
			if got := cacheStatus(callTool(t, gw, "2", "search", `{}`, "")); got != want {
				t.Fatalf("second call cache status = %q, want %q", got, want)
			}
		})
	}
}
