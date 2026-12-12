package proxy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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

// Headers that never change what a backend answers must not split entries.
func TestCache_TransportHeadersDoNotSplitEntries(t *testing.T) {
	up := newCountingUpstream(t, okResult("x"))
	gw, _ := cachingGateway(t, up.URL, cache.Config{}, map[string]config.CacheRule{"search": {}})
	cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, map[string]string{"User-Agent": "a", "Accept": "application/json", "X-Request-Id": "1"})
	if got := cachedCall(t, gw, "/mcp/up/", `{"q":"go"}`, map[string]string{"User-Agent": "b", "X-Request-Id": "2", "Traceparent": "00-aa-bb-01"}); got != "hit" {
		t.Errorf("repeat with other transport headers = %q, want hit", got)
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
