package proxy_test

import (
	"net/url"
	"unicode"
	"unicode/utf8"

	"bufio"
	"fmt"
	"golang.org/x/text/unicode/norm"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
)

// recordingBackend answers every request and records what it was sent.
type recordingBackend struct {
	mu   sync.Mutex
	seen []string // "METHOD request-uri"
	host []string
}

func newRecordingBackend(t *testing.T) (*httptest.Server, *recordingBackend) {
	t.Helper()
	rb := &recordingBackend{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rb.mu.Lock()
		rb.seen = append(rb.seen, r.Method+" "+r.RequestURI)
		rb.host = append(rb.host, r.Host)
		rb.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, rb
}

func (rb *recordingBackend) requests() []string {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return append([]string(nil), rb.seen...)
}

// TestSubPathShapes pins which request paths under /mcp/{server} are
// forwarded. A path that is not a plain, canonical sub-path of the configured
// URL is refused before any backend is contacted.
func TestSubPathShapes(t *testing.T) {
	const body = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	// forwarded is the request URI the backend must see; "" means refused.
	shapes := []struct {
		name, target, forwarded string
	}{
		// Forwarded: clean sub-paths.
		{"no sub-path", "/mcp/up", "/base/"},
		{"root", "/mcp/up/", "/base/"},
		{"one segment", "/mcp/up/message", "/base/message"},
		{"deep", "/mcp/up/a/b/c", "/base/a/b/c"},
		{"trailing slash", "/mcp/up/a/", "/base/a/"},
		{"query kept", "/mcp/up/messages/?session_id=abc", "/base/messages/?session_id=abc"},
		{"dots inside a name", "/mcp/up/a..b", "/base/a..b"},
		{"leading dots name", "/mcp/up/..x", "/base/..x"},
		{"well-known", "/mcp/up/.well-known/x", "/base/.well-known/x"},
		{"encoded space", "/mcp/up/a%20b", "/base/a%20b"},
		{"encoded tilde", "/mcp/up/%7Euser", "/base/~user"},
		{"utf-8", "/mcp/up/caf%C3%A9", "/base/caf%C3%A9"},
		{"query with dot segments is only a query", "/mcp/up/x?p=../../y", "/base/x?p=../../y"},
		{"path parameter only", "/mcp/up/;jsessionid=1", "/base/;jsessionid=1"},
		{"encoded dot inside a name", "/mcp/up/a%2eb", "/base/a.b"},
		// Refused: anything that can leave the configured URL.
		{"encoded dot-dot", "/mcp/up/%2e%2e/x", ""},
		{"encoded dot-dot upper", "/mcp/up/%2E%2E/x", ""},
		{"mixed encoded dot-dot", "/mcp/up/.%2e/x", ""},
		{"encoded dot", "/mcp/up/%2e/x", ""},
		{"encoded dot-dot at end", "/mcp/up/a/%2e%2e", ""},
		{"literal dot-dot", "/mcp/up/a/../x", ""},
		{"two dot leaders", "/mcp/up/%E2%80%A5/x", ""},
		{"ellipsis", "/mcp/up/%E2%80%A6/x", ""},
		{"presentation two dots", "/mcp/up/%EF%B8%B0/x", ""},
		{"small reverse solidus", "/mcp/up/%EF%B9%A8/x", ""},
		{"account of", "/mcp/up/%E2%84%80", ""},
		{"dot-dot with trailing space", "/mcp/up/..%20/x", ""},
		{"dot-dot with leading space", "/mcp/up/%20../x", ""},
		{"dots and spaces", "/mcp/up/.%20./x", ""},
		{"lone space", "/mcp/up/%20/x", "/base/%20/x"},
		{"empty path parameter", "/mcp/up/x/;/y", "/base/x/;/y"},
		{"three dots", "/mcp/up/.../x", ""},
		{"stray percent after decoding", "/mcp/up/%25zz", "/base/%25zz"},
		{"literal percent at end", "/mcp/up/100%25", "/base/100%25"},
		{"literal percent in the middle", "/mcp/up/50%25off", "/base/50%25off"},
		{"lone literal percent", "/mcp/up/%25", "/base/%25"},
		{"percent and one hex digit at the end", "/mcp/up/%254", "/base/%254"},
		{"double encoded letter", "/mcp/up/%2541", "/base/%2541"},
		{"double encoded letter inside a name", "/mcp/up/a%252541b", "/base/a%252541b"},
		{"triple encoded dot-dot", "/mcp/up/%25252e%25252e/x", ""},
		{"percent then encoded slash", "/mcp/up/100%25%252f", ""},
		{"stray percent before an encoded dot-dot", "/mcp/up/%25zz%252e%252e", "/base/%25zz%252e%252e"},
		{"encoded dot-dot after a percent segment", "/mcp/up/%25zz/%252e%252e", ""},
		{"decoded four times is still checked and passes", "/mcp/up/%" + strings.Repeat("25", 3) + "61", "/base/%25252561"},
		{"needs a fifth decode", "/mcp/up/%" + strings.Repeat("25", 4) + "61", ""},
		{"encoded too many times", "/mcp/up/" + "%" + strings.Repeat("25", 6) + "61", ""},
		{"literal dot", "/mcp/up/./x", ""},
		{"empty segment", "/mcp/up/a//b", ""},
		{"encoded slash", "/mcp/up/a%2fb", ""},
		{"encoded slash upper", "/mcp/up/a%2Fb", ""},
		{"encoded backslash", "/mcp/up/a%5cb", ""},
		{"encoded backslash upper", "/mcp/up/a%5Cb", ""},
		{"literal backslash", "/mcp/up/a\\b", ""},
		{"double encoded dot-dot", "/mcp/up/%252e%252e/x", ""},
		{"double encoded slash", "/mcp/up/a%252fb", ""},
		{"nul", "/mcp/up/x%00", ""},
		{"control character", "/mcp/up/x%0a", ""},
		{"del", "/mcp/up/x%7f", ""},
		{"path parameter dot-dot", "/mcp/up/..;/x", ""},
		{"encoded path parameter dot-dot", "/mcp/up/%2e%2e;x/y", ""},
		{"overlong utf-8 dot-dot", "/mcp/up/%c0%ae%c0%ae/x", ""},
		{"fullwidth dot", "/mcp/up/%EF%BC%8E%EF%BC%8E/x", ""},
		{"encoded slash in server segment", "/mcp/up%2f%2e%2e/x", ""},
		{"encoded dot-dot after prefix slash", "/mcp/up/%2e%2e", ""},
	}
	for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		for _, s := range shapes {
			t.Run(method+"/"+s.name, func(t *testing.T) {
				srv, rb := newRecordingBackend(t)
				cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL + "/base", Transport: "http"}}}
				gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
				req := httptest.NewRequest(method, s.target, strings.NewReader(body))
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, req)
				got := rb.requests()
				if s.forwarded == "" {
					if len(got) != 0 {
						t.Fatalf("backend was contacted: %v (status %d)", got, rec.Code)
					}
					// The mux itself redirects a literal ./.. or // before the
					// gateway sees it; every other refusal is the gateway's 400.
					want := http.StatusBadRequest
					switch s.name {
					case "literal dot-dot", "literal dot", "empty segment":
						want = http.StatusTemporaryRedirect
					}
					if rec.Code != want {
						t.Fatalf("status = %d, want %d", rec.Code, want)
					}
					return
				}
				if rec.Code != http.StatusOK || len(got) != 1 || got[0] != method+" "+s.forwarded {
					t.Fatalf("status %d, backend saw %v, want [%s %s]", rec.Code, got, method, s.forwarded)
				}
			})
		}
	}
}

// The escape shapes must be answered by the gateway itself with 400, not by
// the mux or the backend.
func TestSubPathRefusalIs400(t *testing.T) {
	srv, rb := newRecordingBackend(t)
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL + "/base", Transport: "http"}}}
	gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
	for _, target := range []string{"/mcp/up/%2e%2e/x", "/mcp/up/a%2fb", "/mcp/up/%252e%252e/x", "/mcp/up/a%5cb", "/mcp/up/x%00"} {
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", target, rec.Code)
		}
	}
	if got := rb.requests(); len(got) != 0 {
		t.Fatalf("backend was contacted: %v", got)
	}
}

// TestMethodsAllowed: only GET, POST and DELETE are MCP transport methods.
func TestMethodsAllowed(t *testing.T) {
	cases := []struct {
		method string
		ok     bool
	}{
		{http.MethodGet, true}, {http.MethodPost, true}, {http.MethodDelete, true},
		{http.MethodConnect, false}, {http.MethodTrace, false}, {http.MethodOptions, false},
		{http.MethodPut, false}, {http.MethodPatch, false}, {http.MethodHead, false},
		{"BREW", false}, {"get", false},
	}
	for _, c := range cases {
		t.Run(c.method, func(t *testing.T) {
			srv, rb := newRecordingBackend(t)
			cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL, Transport: "http"}}}
			gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, httptest.NewRequest(c.method, "/mcp/up", nil))
			if c.ok {
				if rec.Code != http.StatusOK || len(rb.requests()) != 1 {
					t.Fatalf("status %d, backend saw %v", rec.Code, rb.requests())
				}
				return
			}
			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, POST, DELETE" {
				t.Fatalf("status %d Allow %q, want 405 with Allow: GET, POST, DELETE", rec.Code, rec.Header().Get("Allow"))
			}
			if len(rb.requests()) != 0 {
				t.Fatalf("backend was contacted: %v", rb.requests())
			}
		})
	}
}

// TestForwardedPathAndNonRPCInAudit: an entry for a request that is not a
// JSON-RPC message says what was sent, and names the sub-path when there is one.
func TestForwardedPathAndNonRPCInAudit(t *testing.T) {
	srv, _ := newRecordingBackend(t)
	gw, read := auditGateway(t, srv.URL+"/base", inspMode{nil, integrity.ModeOff})
	for _, c := range []struct{ method, target, body string }{
		{http.MethodPost, "/mcp/up", `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
		{http.MethodPost, "/mcp/up/messages/?session_id=s1", `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
		{http.MethodDelete, "/mcp/up/a/b", ``},
	} {
		gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(c.method, c.target, strings.NewReader(c.body)))
	}
	es := read()
	if len(es) != 3 {
		t.Fatalf("audit entries = %v", es)
	}
	if _, has := es[0]["path"]; has {
		t.Errorf("entry for the configured URL has a path: %v", es[0])
	}
	if es[1]["path"] != "/messages/" {
		t.Errorf("path = %v, want /messages/ (query must not be logged)", es[1]["path"])
	}
	if es[1]["http_method"] != nil {
		t.Errorf("a JSON-RPC request needs no http_method: %v", es[1])
	}
	if es[2]["path"] != "/a/b" || es[2]["http_method"] != "DELETE" {
		t.Errorf("non-JSON-RPC entry = %v, want path /a/b and http_method DELETE", es[2])
	}
}

// TestRefusalsAreAudited: a refused path or method leaves an audit entry
// with the reason and status, and no backend call.
func TestRefusalsAreAudited(t *testing.T) {
	srv, rb := newRecordingBackend(t)
	gw, read := auditGateway(t, srv.URL, inspMode{nil, integrity.ModeOff})
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/mcp/up/%2e%2e/x", nil))
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodConnect, "/mcp/up", nil))
	es := read()
	if len(es) != 2 || len(rb.requests()) != 0 {
		t.Fatalf("entries %v, backend %v", es, rb.requests())
	}
	for i, wantStatus := range []float64{400, 405} {
		if es[i]["allowed"] != false || es[i]["status_code"] != wantStatus || es[i]["reason"] == nil {
			t.Errorf("entry %d = %v", i, es[i])
		}
	}
}

// TestUncleanPathOverTheWire sends the escape over a real connection, as
// curl --path-as-is does, to a gateway fronted by a real server.
func TestUncleanPathOverTheWire(t *testing.T) {
	srv, rb := newRecordingBackend(t)
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL + "/tenants/acme/mcp", Transport: "http"}}}
	front := httptest.NewServer(newGatewayFromConfig(t, cfg, integrity.ModeOff))
	t.Cleanup(front.Close)
	for _, target := range []string{"/mcp/up/%2e%2e/%2e%2e/other/admin", "/mcp/up/%2E%2E%2Fother", "/mcp/up/%252e%252e/other"} {
		for _, method := range []string{"DELETE", "GET", "POST"} {
			conn, err := net.DialTimeout("tcp", front.Listener.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: gw\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", method, target)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("%s %s: %v", method, target, err)
			}
			resp.Body.Close()
			conn.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s %s: status %d, want 400", method, target, resp.StatusCode)
			}
		}
	}
	if got := rb.requests(); len(got) != 0 {
		t.Fatalf("backend was contacted: %v", got)
	}
}

func TestAuditPathIsBounded(t *testing.T) {
	srv, _ := newRecordingBackend(t)
	gw, read := auditGateway(t, srv.URL, inspMode{nil, integrity.ModeOff})
	long := "/mcp/up/" + strings.Repeat("a", 5000)
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, long, nil))
	es := read()
	if len(es) != 1 {
		t.Fatalf("entries: %v", es)
	}
	if p, _ := es[0]["path"].(string); p != "/"+strings.Repeat("a", 511)+"..." {
		t.Fatalf("path = %.20q (len %d), want the first 512 bytes and \"...\"", p, len(p))
	}
	// A path of exactly 512 bytes is logged whole.
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/mcp/up/"+strings.Repeat("b", 511), nil))
	es = read()
	if p, _ := es[1]["path"].(string); p != "/"+strings.Repeat("b", 511) {
		t.Fatalf("512-byte path = len %d", len(p))
	}
	// One byte more is cut.
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/mcp/up/"+strings.Repeat("c", 512), nil))
	es = read()
	if p, _ := es[2]["path"].(string); p != "/"+strings.Repeat("c", 511)+"..." {
		t.Fatalf("513-byte path = len %d", len(p))
	}
}

// http_method is set for a POST whose body is JSON but names no method.
func TestAuditHTTPMethodForBodyWithoutMethod(t *testing.T) {
	srv, _ := newRecordingBackend(t)
	gw, read := auditGateway(t, srv.URL, inspMode{nil, integrity.ModeOff})
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(`{"confirm":true}`)))
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	es := read()
	if len(es) != 2 || es[0]["http_method"] != "POST" || es[1]["http_method"] != nil {
		t.Fatalf("entries = %v", es)
	}
}

// The backend sees its own host name, never the one the client sent: the
// request carries the gateway's injected credentials, so the client must not
// pick which virtual host receives them.
func TestOutboundHostIsTheBackendHost(t *testing.T) {
	srv, rb := newRecordingBackend(t)
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL, Transport: "http", Headers: map[string]string{"Authorization": "Bearer backend-token"}}}}
	gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
	wantHost := strings.TrimPrefix(srv.URL, "http://")
	for _, host := range []string{"other-vhost.internal", "gw.example.com:8080", "", "127.0.0.1", "[::1]:9"} {
		req := httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = host
		req.Header.Set("X-Forwarded-Host", "evil.example")
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("Host %q: status %d", host, rec.Code)
		}
	}
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if len(rb.host) != 5 {
		t.Fatalf("backend saw %d requests", len(rb.host))
	}
	for i, h := range rb.host {
		if h != wantHost {
			t.Errorf("request %d: backend Host = %q, want %q", i, h, wantHost)
		}
	}
}

// The gateway's own /servers and the 502 for a backend that is down do not
// carry a key from the backend URL.
func TestBackendURLSecretsInGatewayOutput(t *testing.T) {
	const secret = "SECRET-IN-URL"
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: "http://svc:" + secret + "@127.0.0.1:1/base?apikey=" + secret, Transport: "http"}}}
	gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/servers", nil))
	if body := rec.Body.String(); strings.Contains(body, secret) || !strings.Contains(body, "127.0.0.1:1/base") {
		t.Errorf("/servers = %s", body)
	}
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), secret) {
		t.Errorf("down backend: %d %s", rec.Code, rec.Body.String())
	}
}

// A secret in the path of a URL is not recognised and is shown as written
// (docs/configuration.md says so).
func TestSecretInURLPathIsShownAsWritten(t *testing.T) {
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: "http://127.0.0.1:1/mcp/TOKEN-IN-PATH/sse", Transport: "http"}}}
	gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/servers", nil))
	if !strings.Contains(rec.Body.String(), "/mcp/TOKEN-IN-PATH/sse") {
		t.Errorf("/servers = %s", rec.Body.String())
	}
}

// Every code point whose NFKC form holds a dot, slash or backslash is refused
// in a path, wherever it sits in the segment: a backend that normalises the
// path would otherwise see a dot segment or a separator.
func TestPathRefusesNFKCLookAlikes(t *testing.T) {
	var runes []rune
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		if strings.ContainsAny(norm.NFKC.String(string(r)), "./\\") {
			runes = append(runes, r)
		}
	}
	if len(runes) < 30 {
		t.Fatalf("found only %d look-alikes; the generator is wrong", len(runes))
	}
	srv, rb := newRecordingBackend(t)
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL, Transport: "http"}}}
	gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
	for _, r := range runes {
		for _, target := range []string{"/mcp/up/" + url.PathEscape(string(r)), "/mcp/up/a" + url.PathEscape(string(r)) + "b"} {
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("U+%04X %q: status %d, want 400", r, string(r), rec.Code)
			}
		}
	}
	if got := rb.requests(); len(got) != 0 {
		t.Fatalf("backend was contacted: %v", got)
	}
}

// A refused request is audited with what was asked for.
func TestRefusalEntriesCarryPathAndMethod(t *testing.T) {
	srv, _ := newRecordingBackend(t)
	gw, read := auditGateway(t, srv.URL, inspMode{nil, integrity.ModeOff})
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/mcp/up/%2e%2e/admin", nil))
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/mcp/up/p", nil))
	es := read()
	if len(es) != 2 {
		t.Fatalf("entries = %v", es)
	}
	if es[0]["path"] != "/../admin" || es[0]["http_method"] != "DELETE" {
		t.Errorf("path refusal entry = %v", es[0])
	}
	if es[1]["path"] != "/p" || es[1]["http_method"] != "PUT" {
		t.Errorf("method refusal entry = %v", es[1])
	}
}

// The client picks the HTTP method token, so the audit entry keeps only its
// first 32 bytes and says it was cut.
func TestAuditHTTPMethodIsBounded(t *testing.T) {
	srv, _ := newRecordingBackend(t)
	gw, read := auditGateway(t, srv.URL, inspMode{nil, integrity.ModeOff})
	long := strings.Repeat("X", 500*1024)
	req, err := http.NewRequest(long, "http://gw/mcp/up/p", nil)
	if err != nil {
		t.Fatal(err)
	}
	gw.ServeHTTP(httptest.NewRecorder(), req)
	gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/mcp/up/p", nil))
	es := read()
	if len(es) != 2 {
		t.Fatalf("entries: %d", len(es))
	}
	if m, _ := es[0]["http_method"].(string); m != strings.Repeat("X", 32)+"..." {
		t.Errorf("http_method = %.50q (len %d), want 32 bytes and \"...\"", m, len(m))
	}
	if es[1]["http_method"] != "DELETE" {
		t.Errorf("short method changed: %v", es[1]["http_method"])
	}
}

func TestAuditMethodBoundary(t *testing.T) {
	srv, _ := newRecordingBackend(t)
	gw, read := auditGateway(t, srv.URL, inspMode{nil, integrity.ModeOff})
	for _, n := range []int{32, 33} {
		req, _ := http.NewRequest(strings.Repeat("Y", n), "http://gw/mcp/up/p", nil)
		gw.ServeHTTP(httptest.NewRecorder(), req)
	}
	es := read()
	if es[0]["http_method"] != strings.Repeat("Y", 32) || es[1]["http_method"] != strings.Repeat("Y", 32)+"..." {
		t.Errorf("entries = %v / %v", es[0]["http_method"], es[1]["http_method"])
	}
}
