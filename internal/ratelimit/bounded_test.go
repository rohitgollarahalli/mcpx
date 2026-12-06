package ratelimit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Tool names come from the client, so the number of per-tool limiters must
// stay bounded no matter how many distinct names are sent (#109).
func TestPerToolLimitersAreBounded(t *testing.T) {
	l := newTestLimiter(true, 0, 0, true, 1000, 1000)
	h := l.Middleware()(okHandler())

	// A tool seen before the flood keeps its own limiter.
	known := l.getToolLimiter("read_file")

	for i := range 10000 {
		req := httptest.NewRequest(http.MethodPost, "/mcp/a", strings.NewReader(toolCallBody(fmt.Sprintf("junk_%d", i))))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	l.toolsMu.RLock()
	n := len(l.tools)
	l.toolsMu.RUnlock()
	if n > maxToolLimiters {
		t.Fatalf("%d named limiters after 10000 distinct names, want at most %d", n, maxToolLimiters)
	}
	if got := l.getToolLimiter("read_file"); got != known {
		t.Error("a tool seen before the flood lost its own limiter")
	}

	// Names past the cap share one overflow limiter.
	a, b := l.getToolLimiter("new_after_cap_1"), l.getToolLimiter("new_after_cap_2")
	if a != b || a != l.overflow {
		t.Error("names past the cap should share the overflow limiter")
	}
}

// The overflow limiter uses tool_rps and tool_burst like a named one, so a
// caller rotating names past the cap shares a single burst.
func TestOverflowLimiterSharesOneBurst(t *testing.T) {
	l := newTestLimiter(true, 0, 0, true, 0.001, 2)
	for i := range maxToolLimiters {
		l.getToolLimiter(fmt.Sprintf("fill_%d", i))
	}
	h := l.Middleware()(okHandler())

	codes := make([]int, 0, 3)
	for i := range 3 {
		req := httptest.NewRequest(http.MethodPost, "/mcp/a", strings.NewReader(toolCallBody(fmt.Sprintf("rotate_%d", i))))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}
	if codes[0] != http.StatusOK || codes[1] != http.StatusOK || codes[2] != http.StatusTooManyRequests {
		t.Errorf("rotating names past the cap: codes %v, want [200 200 429] (one shared burst of 2)", codes)
	}
}

func TestToolLimitersBoundedUnderConcurrency(t *testing.T) {
	l := newTestLimiter(true, 0, 0, true, 1000, 1000)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 1000 {
				l.getToolLimiter(fmt.Sprintf("g%d_%d", g, i))
			}
		}()
	}
	wg.Wait()
	if n := len(l.tools); n > maxToolLimiters {
		t.Fatalf("%d named limiters, want at most %d", n, maxToolLimiters)
	}
}

// A name longer than the spec's 128 characters is not stored as a key.
func TestLongToolNameUsesOverflow(t *testing.T) {
	l := newTestLimiter(true, 0, 0, true, 1000, 1000)
	long := strings.Repeat("a", maxToolNameLen+1)
	if l.getToolLimiter(long) != l.overflow {
		t.Error("over-long name should use the overflow limiter")
	}
	if len(l.tools) != 0 {
		t.Errorf("over-long name was stored: %d keys", len(l.tools))
	}
	edge := strings.Repeat("b", maxToolNameLen)
	if l.getToolLimiter(edge) == l.overflow {
		t.Error("a 128-character name should get its own limiter")
	}
}
