package proxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
)

// Row 3 of #121: MCP 2026-07-28 has no Mcp-Session-Id. A backend that speaks
// only that revision never sends one and answers GET and DELETE with 405. The
// spec asks that of servers, not of an intermediary, so mcpx stays transparent.
// These tests pin that: they go through the real gateway handler.

// seenReq is what a backend saw of one request.
type seenReq struct {
	method  string
	session map[string][]string // every header whose name is Mcp-Session-Id in any case
}

type revision2026Backend struct {
	mu   sync.Mutex
	seen []seenReq
}

// newRevision2026Backend serves a 2026-07-28 style backend: POST gets a plain
// JSON reply with no Mcp-Session-Id, GET and DELETE get 405 with an Allow
// header that has two values.
func newRevision2026Backend(t *testing.T) (*httptest.Server, *revision2026Backend) {
	t.Helper()
	b := &revision2026Backend{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seenReq{method: r.Method, session: map[string][]string{}}
		for k, v := range r.Header {
			if strings.EqualFold(k, "Mcp-Session-Id") {
				s.session[k] = append([]string(nil), v...)
			}
		}
		b.mu.Lock()
		b.seen = append(b.seen, s)
		b.mu.Unlock()
		if r.Method != http.MethodPost {
			w.Header().Add("Allow", "POST")
			w.Header().Add("Allow", "OPTIONS")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusMethodNotAllowed)
			w.Write([]byte("method not allowed by 2026 backend"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, b
}

func (b *revision2026Backend) requests() []seenReq {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]seenReq(nil), b.seen...)
}

// noSessionHeader fails if the reply carries a session id header in any case.
func noSessionHeader(t *testing.T, h http.Header, what string) {
	t.Helper()
	for k, v := range h {
		if strings.EqualFold(k, "Mcp-Session-Id") {
			t.Errorf("%s: reply has %s = %q, want none", what, k, v)
		}
	}
	if v := h.Values("Mcp-Session-Id"); len(v) != 0 {
		t.Errorf("%s: Mcp-Session-Id values = %q, want none", what, v)
	}
}

const sessionPing = `{"jsonrpc":"2.0","id":1,"method":"ping"}`

// A spelling of the header and the values the client sends under it.
var sessionHeaderShapes = []struct {
	name   string
	key    string
	values []string
}{
	{"Mcp-Session-Id", "Mcp-Session-Id", []string{"sess-1"}},
	{"MCP-Session-Id", "MCP-Session-Id", []string{"sess-1"}},
	{"mcp-session-id", "mcp-session-id", []string{"sess-1"}},
	{"repeated with empty first", "Mcp-Session-Id", []string{"", "sess-1"}},
}

// The backend's 405 and its Allow header reach the client unchanged, for GET
// and DELETE, on http and sse, with and without a client session id.
func TestGateway_2026Backend_405AndAllowPassThrough(t *testing.T) {
	for _, transport := range []string{"http", "sse"} {
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			for _, withSession := range []bool{false, true} {
				name := transport + "/" + method
				if withSession {
					name += "/with-session"
				}
				t.Run(name, func(t *testing.T) {
					srv, b := newRevision2026Backend(t)
					cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL, Transport: transport}}}
					gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
					req := httptest.NewRequest(method, "/mcp/up/", nil)
					if withSession {
						req.Header.Set("Mcp-Session-Id", "sess-1")
					}
					rec := httptest.NewRecorder()
					gw.ServeHTTP(rec, req)
					if rec.Code != http.StatusMethodNotAllowed {
						t.Fatalf("status = %d, want 405 from the backend: %s", rec.Code, rec.Body.String())
					}
					if got, want := rec.Header().Values("Allow"), []string{"POST", "OPTIONS"}; strings.Join(got, "|") != strings.Join(want, "|") {
						t.Errorf("Allow = %q, want %q (the backend's, not the gateway's)", got, want)
					}
					if got := rec.Body.String(); got != "method not allowed by 2026 backend" {
						t.Errorf("body = %q, want the backend's body", got)
					}
					noSessionHeader(t, rec.Header(), name)
					if got := b.requests(); len(got) != 1 || got[0].method != method {
						t.Fatalf("backend saw %v, want exactly one %s", got, method)
					}
				})
			}
		}
	}
}

// A client that still sends Mcp-Session-Id (any spelling, repeated, empty
// first) has it reach the backend untouched, on GET, DELETE and POST, and the
// reply gets none added.
func TestGateway_2026Backend_ClientSessionIDReachesBackend(t *testing.T) {
	for _, transport := range []string{"http", "sse"} {
		for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPost} {
			for _, shape := range sessionHeaderShapes {
				t.Run(transport+"/"+method+"/"+shape.name, func(t *testing.T) {
					srv, b := newRevision2026Backend(t)
					cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL, Transport: transport}}}
					gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
					var req *http.Request
					if method == http.MethodPost {
						req = httptest.NewRequest(method, "/mcp/up/", strings.NewReader(sessionPing))
					} else {
						req = httptest.NewRequest(method, "/mcp/up/", nil)
					}
					req.Header[shape.key] = append([]string(nil), shape.values...)
					rec := httptest.NewRecorder()
					gw.ServeHTTP(rec, req)
					wantCode := http.StatusMethodNotAllowed
					if method == http.MethodPost {
						wantCode = http.StatusOK
					}
					if rec.Code != wantCode {
						t.Fatalf("status = %d, want %d: %s", rec.Code, wantCode, rec.Body.String())
					}
					got := b.requests()
					if len(got) != 1 {
						t.Fatalf("backend saw %d requests, want 1", len(got))
					}
					// Go canonicalises names when the backend reads them.
					vals := got[0].session[http.CanonicalHeaderKey(shape.key)]
					if strings.Join(vals, "|") != strings.Join(shape.values, "|") {
						t.Errorf("backend saw Mcp-Session-Id %q (all: %v), want %q", vals, got[0].session, shape.values)
					}
					if len(got[0].session) != 1 {
						t.Errorf("backend saw %d session headers, want 1: %v", len(got[0].session), got[0].session)
					}
					noSessionHeader(t, rec.Header(), "reply")
				})
			}
		}
	}
}

// The 2026-style POST reply carries no session id even when the client sent
// none: mcpx mints nothing.
func TestGateway_2026Backend_NoSessionIDMinted(t *testing.T) {
	for _, transport := range []string{"http", "sse"} {
		t.Run(transport, func(t *testing.T) {
			srv, b := newRevision2026Backend(t)
			cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL, Transport: transport}}}
			gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
			for _, body := range []string{
				`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
				sessionPing,
			} {
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(body)))
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
				}
				noSessionHeader(t, rec.Header(), body)
			}
			for _, r := range b.requests() {
				if len(r.session) != 0 {
					t.Errorf("mcpx added a session header to a backend request: %v", r.session)
				}
			}
		})
	}
}

// stdio and openapi backends have no session: replies carry no session id
// header, with or without a stray one from the client, and GET and DELETE are
// answered 405 by the gateway side.
func TestGateway_StdioNeverAddsSessionID(t *testing.T) {
	gw := stdioGateway(t, nil, nil)
	for _, shape := range append([]struct {
		name   string
		key    string
		values []string
	}{{"none", "", nil}}, sessionHeaderShapes...) {
		t.Run("POST/"+shape.name, func(t *testing.T) {
			for _, body := range []string{
				`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
				`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
			} {
				req := httptest.NewRequest(http.MethodPost, "/mcp/local/", strings.NewReader(body))
				if shape.key != "" {
					req.Header[shape.key] = append([]string(nil), shape.values...)
				}
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
				}
				noSessionHeader(t, rec.Header(), body)
			}
		})
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/mcp/local/", nil)
			req.Header.Set("Mcp-Session-Id", "sess-1")
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want 405", rec.Code)
			}
			noSessionHeader(t, rec.Header(), method)
		})
	}
}

func TestGateway_OpenAPINeverAddsSessionID(t *testing.T) {
	api := newRestAPI(t)
	gw := openapiGateway(t, openapiServer(t, api), gwOpts{})
	for _, shape := range append([]struct {
		name   string
		key    string
		values []string
	}{{"none", "", nil}}, sessionHeaderShapes...) {
		t.Run("POST/"+shape.name, func(t *testing.T) {
			for _, body := range []string{
				`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
				`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
			} {
				req := httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(body))
				if shape.key != "" {
					req.Header[shape.key] = append([]string(nil), shape.values...)
				}
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
				}
				noSessionHeader(t, rec.Header(), body)
			}
		})
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/mcp/up/", nil)
			req.Header.Set("Mcp-Session-Id", "sess-1")
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want 405", rec.Code)
			}
			if got := rec.Header().Values("Allow"); len(got) != 1 || got[0] != "POST" {
				t.Errorf("Allow = %q, want [POST]", got)
			}
			noSessionHeader(t, rec.Header(), method)
		})
	}
}

// An older backend (2025-06-18, 2025-11-25) that mints a session id keeps
// working: the id on its initialize reply reaches the client as sent, in the
// spelling and with the values the backend used.
func TestGateway_OlderBackendSessionIDPassesThrough(t *testing.T) {
	for _, transport := range []string{"http", "sse"} {
		for _, key := range []string{"Mcp-Session-Id", "MCP-Session-Id"} {
			t.Run(transport+"/"+key, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header()[http.CanonicalHeaderKey(key)] = []string{"sess-9", "sess-10"}
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
				}))
				t.Cleanup(srv.Close)
				cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: srv.URL, Transport: transport}}}
				gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(
					`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)))
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
				}
				if got := rec.Header().Values("Mcp-Session-Id"); strings.Join(got, "|") != "sess-9|sess-10" {
					t.Errorf("Mcp-Session-Id = %q, want [sess-9 sess-10]", got)
				}
			})
		}
	}
}

// A header that a message names in its Connection header is hop-by-hop
// (RFC 9110 section 7.6.1) and is removed, whatever its name. Mcp-Session-Id is
// no exception, on a request (any Connection list that names it) or on a reply
// whose Connection header names it alone. This runs over a real listener and
// client so the real hop-by-hop handling is on the path.
func TestGateway_SessionIDNamedInConnectionIsDropped(t *testing.T) {
	for _, transport := range []string{"http", "sse"} {
		for _, conn := range []string{"Mcp-Session-Id", "close, mcp-session-id"} {
			t.Run(transport+"/"+conn, func(t *testing.T) {
				var mu sync.Mutex
				var seen []string
				backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					seen = append(seen, r.Header.Values("Mcp-Session-Id")...)
					mu.Unlock()
					// The reply names its own session header in Connection too.
					// Only this plain form: with a "close" token Go's client
					// transport removes Connection before the gateway sees it.
					w.Header().Set("Mcp-Session-Id", "from-backend")
					w.Header().Set("Connection", "Mcp-Session-Id")
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
				}))
				t.Cleanup(backend.Close)
				cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: backend.URL, Transport: transport}}}
				front := httptest.NewServer(newGatewayFromConfig(t, cfg, integrity.ModeOff))
				t.Cleanup(front.Close)

				req, err := http.NewRequest(http.MethodPost, front.URL+"/mcp/up/", strings.NewReader(sessionPing))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Mcp-Session-Id", "from-client")
				req.Header.Set("Connection", conn)
				resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
				if err != nil {
					t.Fatalf("request: %v", err)
				}
				defer resp.Body.Close()
				io.Copy(io.Discard, resp.Body)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				mu.Lock()
				got := append([]string(nil), seen...)
				mu.Unlock()
				if len(got) != 0 {
					t.Errorf("backend saw Mcp-Session-Id %q, want none (named in Connection)", got)
				}
				if v := resp.Header.Values("Mcp-Session-Id"); len(v) != 0 {
					t.Errorf("client got Mcp-Session-Id %q, want none (named in Connection)", v)
				}
			})
		}
	}
}

// A body on GET or DELETE is checked like a POST body: with a policy set or
// integrity enforcing, one that is not a JSON-RPC message gets 400 and the
// backend is not contacted. Without a body the request is forwarded.
func TestGateway_GetDeleteBodyIsScreened(t *testing.T) {
	modes := []struct {
		name string
		cfg  func(url string) *config.Config
		mode integrity.Mode
		body string
	}{
		{"policy", func(url string) *config.Config {
			return &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: url, Transport: "http",
				Policy: &config.Policy{DenyTools: []string{"delete_file"}}}}}
		}, integrity.ModeOff, "x"},
		{"enforce", func(url string) *config.Config {
			return &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: url, Transport: "http"}}}
		}, integrity.ModeEnforce, "{}"},
	}
	for _, m := range modes {
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			t.Run(m.name+"/"+method, func(t *testing.T) {
				srv, b := newRevision2026Backend(t)
				gw := newGatewayFromConfig(t, m.cfg(srv.URL), m.mode)
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, httptest.NewRequest(method, "/mcp/up/", strings.NewReader(m.body)))
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("with body: status = %d, want 400", rec.Code)
				}
				if got := b.requests(); len(got) != 0 {
					t.Fatalf("backend contacted: %v", got)
				}
				rec = httptest.NewRecorder()
				gw.ServeHTTP(rec, httptest.NewRequest(method, "/mcp/up/", nil))
				if rec.Code != http.StatusMethodNotAllowed {
					t.Fatalf("without body: status = %d, want the backend's 405", rec.Code)
				}
				if got := b.requests(); len(got) != 1 {
					t.Fatalf("backend saw %v, want 1 request", got)
				}
			})
		}
	}
}
