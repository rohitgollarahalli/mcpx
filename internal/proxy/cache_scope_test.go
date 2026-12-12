package proxy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// cachedCall sends a tools/call for "search" to target with extra headers.
func cachedCall(t *testing.T, gw http.Handler, target, args string, hdr map[string]string) string {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":%s}}`, args)
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", target, rec.Code, rec.Body.String())
	}
	return cacheStatus(rec)
}

// The reply of a backend can depend on the sub-path, the query and the
// headers; calls that differ in any of them must not share a cache entry,
// while an identical repeat is still a hit.
func TestCache_KeyIncludesSubPathQueryAndHeaders(t *testing.T) {
	cfgs := []struct {
		name         string
		first, other string
		hdrA, hdrB   map[string]string
	}{
		{"sub-path", "/mcp/up/", "/mcp/up/tenantB", nil, nil},
		{"deeper sub-path", "/mcp/up/a", "/mcp/up/a/b", nil, nil},
		{"query", "/mcp/up/", "/mcp/up/?t=2", nil, nil},
		{"other query", "/mcp/up/?t=1", "/mcp/up/?t=2", nil, nil},
		{"session", "/mcp/up/", "/mcp/up/", nil, map[string]string{"Mcp-Session-Id": "OTHER"}},
		{"two sessions", "/mcp/up/", "/mcp/up/", map[string]string{"Mcp-Session-Id": "A"}, map[string]string{"Mcp-Session-Id": "B"}},
		{"custom header", "/mcp/up/", "/mcp/up/", nil, map[string]string{"X-Tenant": "b"}},
		{"custom header value", "/mcp/up/", "/mcp/up/", map[string]string{"X-Tenant": "a"}, map[string]string{"X-Tenant": "b"}},
	}
	for _, tc := range cfgs {
		t.Run(tc.name, func(t *testing.T) {
			up := newCountingUpstream(t, okResult("x"))
			gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
			if got := cachedCall(t, gw, tc.first, `{"q":"go"}`, tc.hdrA); got != "miss" {
				t.Fatalf("first = %q, want miss", got)
			}
			if got := cachedCall(t, gw, tc.other, `{"q":"go"}`, tc.hdrB); got != "miss" {
				t.Errorf("same call through another sub-path/query/header = %q, want miss", got)
			}
			if got := cachedCall(t, gw, tc.first, `{"q":"go"}`, tc.hdrA); got != "hit" {
				t.Errorf("identical repeat = %q, want hit", got)
			}
		})
	}
}

// Every header a backend might answer by is part of the scope: two values of
// it must not share an entry (the header classes the review named, plus
// custom ones), and an identical repeat is a hit.
func TestCache_EveryForwardedHeaderIsInTheScope(t *testing.T) {
	for _, h := range []string{"Authorization", "Cookie", "Forwarded", "Origin", "User-Agent", "Accept", "Accept-Language",
		"Mcp-Protocol-Version", "Mcp-Session-Id", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip",
		"X-Api-Key", "X-Tenant", "Baggage", "Sentry-Trace", "Idempotency-Key", "Sec-Fetch-Mode", "If-None-Match", "Referer"} {
		t.Run(h, func(t *testing.T) {
			up := newCountingUpstream(t, okResult("x"))
			gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
			if got := cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, map[string]string{h: "userA"}); got != "miss" {
				t.Fatalf("first = %q", got)
			}
			if got := cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, map[string]string{h: "userB"}); got != "miss" {
				t.Errorf("%s: other value = %q, want miss", h, got)
			}
			if got := cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, map[string]string{h: "userA"}); got != "hit" {
				t.Errorf("%s: identical repeat = %q, want hit", h, got)
			}
			if got := cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, nil); got != "miss" {
				t.Errorf("%s: with the header absent = %q, want miss", h, got)
			}
		})
	}
}

// Only the documented skip list is left out of the scope: values of these
// never split entries.
func TestCache_SkipListHeadersDoNotSplitEntries(t *testing.T) {
	for _, h := range []string{"Accept-Encoding", "Connection", "Content-Type", "Traceparent", "Tracestate", "B3",
		"X-B3-Traceid", "X-B3-Spanid", "X-B3-Parentspanid", "X-B3-Sampled", "X-B3-Flags", "Keep-Alive", "Te", "Transfer-Encoding", "Upgrade", "Content-Length", "X-Request-Id", "X-Correlation-Id", "X-Amzn-Trace-Id", "Cf-Ray"} {
		t.Run(h, func(t *testing.T) {
			up := newCountingUpstream(t, okResult("x"))
			gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
			cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, map[string]string{h: "1"})
			if got := cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, map[string]string{h: "2"}); got != "hit" {
				t.Errorf("%s: other value = %q, want hit", h, got)
			}
		})
	}
}

// An object argument and an array argument that would flatten to the same
// list must not share an entry.
func TestCache_ObjectAndArrayArgumentsDoNotCollide(t *testing.T) {
	pairs := [][2]string{
		{`{"x":{"a":1}}`, `{"x":["a",1]}`},
		{`{"y":{}}`, `{"y":[]}`},
		{`{"x":{"a":{"b":2}}}`, `{"x":["a",["b",2]]}`},
	}
	for _, p := range pairs {
		up := newCountingUpstream(t, okResult("x"))
		gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
		cachedCall(t, gw, "/mcp/up/", p[0], nil)
		if got := cachedCall(t, gw, "/mcp/up/", p[1], nil); got != "miss" {
			t.Errorf("%s then %s: second = %q, want miss", p[0], p[1], got)
		}
		if got := cachedCall(t, gw, "/mcp/up/", p[0], nil); got != "hit" {
			t.Errorf("repeat of %s = %q, want hit", p[0], got)
		}
	}
}

// A JSON reply that arrives in parts is cached (#227) and the entry is still
// scoped by request headers: the same call with another Authorization does not
// get it, an identical repeat does.
func TestCache_PartsReplyIsCachedPerAuthorization(t *testing.T) {
	up, calls := partsUpstream(t, "application/json", bigResult(2048), 300*time.Millisecond, true)
	gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
	call := func(token string) string {
		return cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, map[string]string{"Authorization": "Bearer " + token})
	}
	if got := call("A"); got != "miss" {
		t.Fatalf("first = %q", got)
	}
	if got := call("A"); got != "hit" {
		t.Errorf("identical repeat of a reply that arrived in parts = %q, want hit", got)
	}
	if got := call("B"); got != "miss" {
		t.Errorf("another Authorization = %q, want miss", got)
	}
	if got := call("B"); got != "hit" {
		t.Errorf("repeat with the other Authorization = %q, want hit", got)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("upstream calls = %d, want 2", n)
	}
}
