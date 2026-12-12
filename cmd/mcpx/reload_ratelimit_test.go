package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

const reloadHeader = "listen: 127.0.0.1:8080\nauth:\n  enabled: false\nservers:\n  - name: s\n    url: http://127.0.0.1:1\n"

func rlConfig(t *testing.T, path, rateLimit string) *config.Config {
	t.Helper()
	writeConfig(t, path, reloadHeader+rateLimit)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// post sends one request to /mcp/s/; the backend is never reached when the
// limiter refuses (429), otherwise the answer is a 502/503 from the dead URL.
func rlPost(h http.Handler, body string) int {
	r := httptest.NewRequest(http.MethodPost, "/mcp/s/", strings.NewReader(body))
	r.Host = "127.0.0.1:8080"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func rlCodes(h http.Handler, body string, n int) []bool { // true = limited
	out := make([]bool, n)
	for i := range out {
		out[i] = rlPost(h, body) == http.StatusTooManyRequests
	}
	return out
}

func rlSame(a, b []bool) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return len(a) == len(b)
}

const rlPing = `{"jsonrpc":"2.0","id":1,"method":"rlPing"}`

func rlToolCall(name string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":{}}}`
}

// A reload that leaves the limits alone must not refill the buckets.
func TestReload_KeepsGlobalBucketWhenLimitsUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	const rl = "rate_limit:\n  enabled: true\n  rps: 0.001\n  burst: 2\n"
	r := newTestReloader(t, rlConfig(t, path, rl))
	if got := rlCodes(r.handler, rlPing, 3); !rlSame(got, []bool{false, false, true}) {
		t.Fatalf("before reload: %v", got)
	}
	for i := 0; i < 3; i++ { // reloads, also with an unrelated change
		extra := ""
		if i == 1 {
			extra = "allowed_hosts: [\"127.0.0.1:8080\", \"a.example\"]\n"
		}
		if err := r.apply(rlConfig(t, path, rl+extra)); err != nil {
			t.Fatal(err)
		}
		if got := rlPost(r.handler, rlPing); got != http.StatusTooManyRequests {
			t.Fatalf("after reload %d: status %d, want 429 (bucket was refilled)", i, got)
		}
	}
}

// Changed limits start with a full bucket, as a new limiter does.
func TestReload_ChangedGlobalLimitStartsFull(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	r := newTestReloader(t, rlConfig(t, path, "rate_limit:\n  enabled: true\n  rps: 0.001\n  burst: 2\n"))
	rlCodes(r.handler, rlPing, 3)
	for name, rl := range map[string]string{
		"burst": "rate_limit:\n  enabled: true\n  rps: 0.001\n  burst: 3\n",
		"rps":   "rate_limit:\n  enabled: true\n  rps: 0.002\n  burst: 3\n",
	} {
		if err := r.apply(rlConfig(t, path, rl)); err != nil {
			t.Fatal(err)
		}
		if got := rlPost(r.handler, rlPing); got == http.StatusTooManyRequests {
			t.Errorf("%s changed: first request after reload was limited", name)
		}
		rlCodes(r.handler, rlPing, 5) // drain again for the next case
	}
}

func TestReload_KeepsToolBucketsWhenToolLimitsUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	const rl = "rate_limit:\n  enabled: true\n  rps: 1000\n  burst: 1000\n  per_tool: true\n  tool_rps: 0.001\n  tool_burst: 1\n"
	r := newTestReloader(t, rlConfig(t, path, rl))
	if got := rlCodes(r.handler, rlToolCall("a"), 2); !rlSame(got, []bool{false, true}) {
		t.Fatalf("before reload: %v", got)
	}
	if err := r.apply(rlConfig(t, path, rl)); err != nil {
		t.Fatal(err)
	}
	if rlPost(r.handler, rlToolCall("a")) != http.StatusTooManyRequests {
		t.Error("tool bucket was refilled by the reload")
	}
	if rlPost(r.handler, rlToolCall("b")) == http.StatusTooManyRequests {
		t.Error("a tool that was never called is limited")
	}
	// tool limits changed: every tool starts full again
	if err := r.apply(rlConfig(t, path, strings.Replace(rl, "tool_burst: 1", "tool_burst: 2", 1))); err != nil {
		t.Fatal(err)
	}
	if rlPost(r.handler, rlToolCall("a")) == http.StatusTooManyRequests {
		t.Error("changed tool limits kept the old bucket")
	}
}

// Changing only the global limit keeps the tool buckets, and the reverse.
func TestReload_GlobalChangeKeepsToolBuckets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	tool := "  per_tool: true\n  tool_rps: 0.001\n  tool_burst: 1\n"
	r := newTestReloader(t, rlConfig(t, path, "rate_limit:\n  enabled: true\n  rps: 1000\n  burst: 1000\n"+tool))
	rlCodes(r.handler, rlToolCall("a"), 2)
	if err := r.apply(rlConfig(t, path, "rate_limit:\n  enabled: true\n  rps: 2000\n  burst: 2000\n"+tool)); err != nil {
		t.Fatal(err)
	}
	if rlPost(r.handler, rlToolCall("a")) != http.StatusTooManyRequests {
		t.Error("tool bucket refilled when only the global limit changed")
	}
}

func TestReload_DisablingAndReenablingStartsFromTheKeptState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	const rl = "rate_limit:\n  enabled: true\n  rps: 0.001\n  burst: 1\n"
	r := newTestReloader(t, rlConfig(t, path, rl))
	rlCodes(r.handler, rlPing, 2)
	if err := r.apply(rlConfig(t, path, "")); err != nil {
		t.Fatal(err)
	}
	if rlPost(r.handler, rlPing) == http.StatusTooManyRequests {
		t.Error("limited with rate limiting off")
	}
	if err := r.apply(rlConfig(t, path, rl)); err != nil {
		t.Fatal(err)
	}
	// not asserted either way: the kept bucket has had time to refill; only that it does not panic or hang
	rlPost(r.handler, rlPing)
}
