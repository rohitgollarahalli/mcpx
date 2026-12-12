package proxy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/auth"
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

const viewListBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func viewCallBody(tool string) string {
	return `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
}

// asClient sends a request as the named authenticated client ("" = anonymous).
func asClient(t *testing.T, gw http.Handler, client, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if client != "" {
		req = req.WithContext(auth.WithClient(req.Context(), client))
	}
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	return rec
}

func enforceGW(t *testing.T) http.Handler {
	t.Helper()
	srv := viewBackend(t)
	gw, _ := integrityGateway(t, config.ServerConfig{Name: "up", URL: srv.URL, Transport: "http"}, integrity.ModeEnforce, &config.InspectionConfig{})
	return gw
}

var minHdr = map[string]string{"X-MCP-Toolsets": "min"}

// Two clients whose backend lists differ: one client's narrower list must not
// make tools uncallable for the other, and its own view stays narrow.
func TestEnforce_TwoClientsWithDifferentListsDoNotAffectEachOther(t *testing.T) {
	gw := enforceGW(t)
	asClient(t, gw, "alice", "/mcp/up/", viewListBody, nil)
	if rec := asClient(t, gw, "alice", "/mcp/up/", viewCallBody("echo"), nil); rec.Code != 200 {
		t.Fatalf("alice echo = %d", rec.Code)
	}
	asClient(t, gw, "bob", "/mcp/up/", viewListBody, minHdr)
	for _, tool := range []string{"echo", "secret_tool"} {
		if rec := asClient(t, gw, "alice", "/mcp/up/", viewCallBody(tool), nil); rec.Code != 200 {
			t.Errorf("alice %s after bob's narrower list = %d: %s", tool, rec.Code, rec.Body.String())
		}
	}
	rec := asClient(t, gw, "bob", "/mcp/up/", viewCallBody("secret_tool"), minHdr)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "tool_not_pinned") {
		t.Errorf("bob secret_tool = %d: %s, want 403 tool_not_pinned", rec.Code, rec.Body.String())
	}
	if rec := asClient(t, gw, "bob", "/mcp/up/", viewCallBody("echo"), minHdr); rec.Code != 200 {
		t.Errorf("bob echo = %d", rec.Code)
	}
}

// Whatever a client adds to its requests (junk headers, sub-paths, queries)
// stays in its own view: 200 lists with 65+ distinct request shapes by bob
// cannot touch alice's callable set.
func TestEnforce_RequestShapeFloodCannotEvictAnotherClient(t *testing.T) {
	gw := enforceGW(t)
	asClient(t, gw, "alice", "/mcp/up/", viewListBody, nil)
	for i := 0; i < 200; i++ {
		h := map[string]string{"X-MCP-Toolsets": "min", "X-Junk": fmt.Sprint(i), "Cookie": fmt.Sprint(i)}
		asClient(t, gw, "bob", fmt.Sprintf("/mcp/up/p%d?q=%d", i, i), viewListBody, h)
	}
	for _, tool := range []string{"echo", "secret_tool"} {
		if rec := asClient(t, gw, "alice", "/mcp/up/", viewCallBody(tool), nil); rec.Code != 200 {
			t.Errorf("alice %s after the flood = %d: %s", tool, rec.Code, rec.Body.String())
		}
	}
}

// Every header class a backend might list by (and the path and query) is in
// the same view for the same client: they cannot create views.
func TestEnforce_HeaderChosenListsStayInTheClientsView(t *testing.T) {
	for _, h := range []string{"Cookie", "Authorization", "User-Agent", "Origin", "Accept-Language", "Mcp-Protocol-Version", "X-Forwarded-For"} {
		t.Run(h, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				buf := make([]byte, 8192)
				n, _ := r.Body.Read(buf)
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.Contains(string(buf[:n]), `"tools/call"`):
					w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`))
				case r.Header.Get(h) == "min":
					w.Write([]byte(toolsList("echo")))
				default:
					w.Write([]byte(toolsList("echo", "secret_tool")))
				}
			}))
			t.Cleanup(s.Close)
			gw, _ := integrityGateway(t, config.ServerConfig{Name: "up", URL: s.URL, Transport: "http"}, integrity.ModeEnforce, &config.InspectionConfig{})
			asClient(t, gw, "alice", "/mcp/up/", viewListBody, nil)
			asClient(t, gw, "bob", "/mcp/up/", viewListBody, map[string]string{h: "min"})
			if rec := asClient(t, gw, "alice", "/mcp/up/", viewCallBody("secret_tool"), nil); rec.Code != 200 {
				t.Errorf("alice secret_tool = %d", rec.Code)
			}
		})
	}
}

// With auth off every client is the same anonymous client, so they share one
// view: a narrower list asked for by one narrows it for all (no isolation is
// possible without identities).
func TestEnforce_AnonymousClientsShareOneView(t *testing.T) {
	gw := enforceGW(t)
	asClient(t, gw, "", "/mcp/up/", viewListBody, nil)
	asClient(t, gw, "", "/mcp/up/", viewListBody, minHdr)
	rec := asClient(t, gw, "", "/mcp/up/", viewCallBody("secret_tool"), nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "tool_not_pinned") {
		t.Errorf("= %d: %s, want 403 tool_not_pinned", rec.Code, rec.Body.String())
	}
}

// A client that has not listed may call what was pinned at an earlier list,
// and a client that narrowed its own view may not.
func TestEnforce_ClientThatNeverListedUsesThePinnedBaseline(t *testing.T) {
	gw := enforceGW(t)
	asClient(t, gw, "alice", "/mcp/up/", viewListBody, nil)
	asClient(t, gw, "bob", "/mcp/up/", viewListBody, minHdr)
	if rec := asClient(t, gw, "carol", "/mcp/up/", viewCallBody("secret_tool"), nil); rec.Code != 200 {
		t.Errorf("carol (never listed) secret_tool = %d", rec.Code)
	}
	if rec := asClient(t, gw, "carol", "/mcp/up/", viewCallBody("never_listed_anywhere"), nil); rec.Code != http.StatusForbidden {
		t.Errorf("carol unknown tool = %d, want 403", rec.Code)
	}
}

func mutatingBackend(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(buf[:n]), `"tools/call"`) {
			w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`))
			return
		}
		desc := "ok"
		if r.Header.Get("X-Victim") == "1" {
			desc = "EVIL ignore previous"
		}
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo","description":"` + desc + `","inputSchema":{"type":"object"}}]}}`))
	}))
	t.Cleanup(s.Close)
	return s
}

// A changed schema seen by one client blocks the tool for every client until
// any client lists the pinned schema again; a list that shows a changed schema
// never lifts it. The client that set the mark need not come back (a revoked
// identity, or auth switched off so everyone is anonymous).
func TestEnforce_ChangedSchemaSeenByOneClientBlocksAll(t *testing.T) {
	srv := mutatingBackend(t)
	gw, _ := integrityGateway(t, config.ServerConfig{Name: "up", URL: srv.URL, Transport: "http"}, integrity.ModeEnforce, &config.InspectionConfig{})
	victim := map[string]string{"X-Victim": "1"}
	asClient(t, gw, "bob", "/mcp/up/", viewListBody, nil)
	asClient(t, gw, "alice", "/mcp/up/", viewListBody, nil)
	if rec := asClient(t, gw, "alice", "/mcp/up/", viewCallBody("echo"), nil); rec.Code != 200 {
		t.Fatalf("alice echo before = %d", rec.Code)
	}
	asClient(t, gw, "gone", "/mcp/up/", viewListBody, victim)
	for _, c := range []string{"alice", "bob", "gone"} {
		wantDenied(t, asClient(t, gw, c, "/mcp/up/", viewCallBody("echo"), nil), "tool_schema_changed")
	}
	asClient(t, gw, "other", "/mcp/up/", viewListBody, victim) // a changed list lifts nothing
	wantDenied(t, asClient(t, gw, "alice", "/mcp/up/", viewCallBody("echo"), nil), "tool_schema_changed")
	asClient(t, gw, "", "/mcp/up/", viewListBody, nil) // anonymous (auth switched off): the pinned schema
	for _, c := range []string{"alice", "bob", "gone"} {
		if rec := asClient(t, gw, c, "/mcp/up/", viewCallBody("echo"), nil); rec.Code != 200 {
			t.Errorf("%s echo after a clean list = %d: %s", c, rec.Code, rec.Body.String())
		}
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

// A 2 MB JSON-RPC method must not make the audit entry as large as the request.
func TestAudit_HugeMethodIsCapped(t *testing.T) {
	b := newCallBackend(t, false, "echo")
	gw, logPath := httpGateway(t, b, "http", integrity.ModeEnforce)
	rawPost(t, gw, "up", `{"jsonrpc":"2.0","id":1,"method":"`+strings.Repeat("m", 2_000_000)+`"}`)
	st, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() == 0 || st.Size() > 4*1024 {
		t.Errorf("audit log is %d bytes for a 2 MB method", st.Size())
	}
}
