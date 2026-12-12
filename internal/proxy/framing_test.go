package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
)

// TestBodyFramingWithoutPolicy: on a server with no policy, inspection or
// DLP a body that is a batch, starts with a byte order mark or has data after
// the JSON value is refused with 400, because the gateway cannot read what
// it carries (per-tool rate limits and the audit entry would miss it). Other
// bodies are forwarded as before.
func TestBodyFramingWithoutPolicy(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rl","arguments":{}}}`
	shapes := []struct {
		name, body string
		refused    bool
	}{
		{"batch", "[" + call + "," + call + "]", true},
		{"batch with leading space", "  \n\t[" + call + "]", true},
		{"empty batch", "[]", true},
		{"batch of numbers", "[1,2]", true},
		{"unterminated batch", "[" + call, true},
		{"bom then object", "\xef\xbb\xbf" + call, true},
		{"bom then batch", "\xef\xbb\xbf[" + call + "]", true},
		{"two objects", call + " " + call, true},
		{"two objects, newline", call + "\n" + call, true},
		{"object then garbage", call + " x", true},
		{"object then array", call + "[]", true},
		{"object then nul", call + "\x00", true},
		{"single call", call, false},
		{"single call, surrounding space", " \r\n\t" + call + "\r\n", false},
		{"empty body", "", false},
		{"null", "null", false},
		{"empty object", "{}", false},
		{"response with array result", `{"jsonrpc":"2.0","id":1,"result":[]}`, false},
		{"call with array params", `{"jsonrpc":"2.0","id":1,"method":"x","params":[1,{"a":[2]}]}`, false},
		{"plain text", "hello", false},
		{"truncated object", `{"jsonrpc":"2.0","id":`, false},
		{"string", `"[1]"`, false},
		{"non-ASCII", `{"jsonrpc":"2.0","id":1,"method":"x","params":{"q":"café ü"}}`, false},
		{"bracket inside string value", `{"jsonrpc":"2.0","id":1,"method":"x","params":{"q":"] ["}}`, false},
	}
	for _, s := range shapes {
		t.Run(s.name, func(t *testing.T) {
			srv, rb := newRecordingBackend(t)
			cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL, Transport: "http"}}}
			gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(s.body)))
			if s.refused {
				if rec.Code != http.StatusBadRequest || len(rb.requests()) != 0 {
					t.Fatalf("status %d, backend saw %v; want 400 and nothing", rec.Code, rb.requests())
				}
				return
			}
			if rec.Code != http.StatusOK || len(rb.requests()) != 1 {
				t.Fatalf("status %d, backend saw %v; want forwarded", rec.Code, rb.requests())
			}
		})
	}
}

func TestBodyFramingRefusalIsAudited(t *testing.T) {
	srv, _ := newRecordingBackend(t)
	gw, read := auditGateway(t, srv.URL, inspMode{nil, integrity.ModeOff})
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]`)))
	es := read()
	if len(es) != 1 || es[0]["allowed"] != false || es[0]["status_code"] != float64(400) || es[0]["reason"] == nil {
		t.Fatalf("entries = %v", es)
	}
}
