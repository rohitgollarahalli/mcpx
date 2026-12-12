package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
)

// viewBackend answers tools/list with a list that depends on what the client
// sent: a header, the sub-path or the query.
func viewBackend(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(buf[:n]), `"tools/call"`) {
			w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`))
			return
		}
		if r.Header.Get("X-MCP-Toolsets") == "min" || r.URL.Path == "/min" || r.URL.Query().Get("set") == "min" {
			w.Write([]byte(toolsList("echo")))
			return
		}
		w.Write([]byte(toolsList("echo", "secret_tool")))
	}))
	t.Cleanup(s.Close)
	return s
}

func viewReq(t *testing.T, gw http.Handler, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	return rec
}

const viewListBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func viewCallBody(tool string) string {
	return `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
}

// A narrower tools/list asked for by one client (through a header, the
// sub-path or the query) must not make tools uncallable for another client.
func TestEnforce_NarrowerListOfOneViewDoesNotAffectAnother(t *testing.T) {
	cases := []struct {
		name         string
		targetA      string
		targetB      string
		hdrA, hdrB   map[string]string
		wantBCallsOK bool
	}{
		{"header", "/mcp/up/", "/mcp/up/", nil, map[string]string{"X-MCP-Toolsets": "min"}, true},
		{"subpath", "/mcp/up/", "/mcp/up/min", nil, nil, true},
		{"query", "/mcp/up/", "/mcp/up/?set=min", nil, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := viewBackend(t)
			gw, _ := integrityGateway(t, config.ServerConfig{Name: "up", URL: srv.URL, Transport: "http"}, integrity.ModeEnforce, &config.InspectionConfig{})
			viewReq(t, gw, tc.targetA, viewListBody, tc.hdrA)
			if rec := viewReq(t, gw, tc.targetA, viewCallBody("echo"), tc.hdrA); rec.Code != 200 {
				t.Fatalf("A first call = %d: %s", rec.Code, rec.Body.String())
			}
			viewReq(t, gw, tc.targetB, viewListBody, tc.hdrB) // B sees a narrower list
			if rec := viewReq(t, gw, tc.targetA, viewCallBody("echo"), tc.hdrA); rec.Code != 200 {
				t.Fatalf("A echo after B's narrower list = %d: %s", rec.Code, rec.Body.String())
			}
			if rec := viewReq(t, gw, tc.targetA, viewCallBody("secret_tool"), tc.hdrA); rec.Code != 200 {
				t.Fatalf("A secret_tool after B's narrower list = %d: %s", rec.Code, rec.Body.String())
			}
			// B's own view really is narrower: its call to the tool it was not shown is refused.
			rec := viewReq(t, gw, tc.targetB, viewCallBody("secret_tool"), tc.hdrB)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "tool_not_pinned") {
				t.Fatalf("B secret_tool = %d: %s, want 403 tool_not_pinned", rec.Code, rec.Body.String())
			}
			if rec := viewReq(t, gw, tc.targetB, viewCallBody("echo"), tc.hdrB); rec.Code != 200 {
				t.Fatalf("B echo = %d", rec.Code)
			}
		})
	}
}

// A backend that removes a tool for everyone still makes it uncallable (the
// rug-pull protection is intact for one view).
func TestEnforce_RemovalWithinOneViewStillUnlists(t *testing.T) {
	b := newCallBackend(t, false, "a", "b")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	b.set(toolsList("a"))
	listTools(t, gw)
	wantDenied(t, callNamed(t, gw, "up", "b"), "tool_not_pinned")
	if rec := callNamed(t, gw, "up", "a"); rec.Code != 200 {
		t.Fatalf("a = %d", rec.Code)
	}
}

// A huge tool name must not make audit entries as large as the request.
func TestAudit_HugeToolNameIsCapped(t *testing.T) {
	b := newCallBackend(t, false, "echo")
	gw, logPath := httpGateway(t, b, "http", integrity.ModeEnforce)
	huge := strings.Repeat("n", 3_500_000)
	for i := 0; i < 3; i++ {
		wantDenied(t, callNamed(t, gw, "up", huge), "tool_not_pinned")
	}
	st, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > 8*1024 {
		t.Errorf("audit log grew to %d bytes for 3 calls with a 3.5 MB tool name", st.Size())
	}
}
