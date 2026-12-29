package openapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// upstream is a fake REST API that records what it received.
type upstream struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []*http.Request
	// bodies holds request bodies in the same order as got.
	bodies []string
	// respond, when set, writes the response; default 200 {"ok":true}.
	respond func(w http.ResponseWriter, r *http.Request)
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.got = append(u.got, r)
		u.bodies = append(u.bodies, string(b))
		fn := u.respond
		u.mu.Unlock()
		if fn != nil {
			fn(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) last(t *testing.T) (*http.Request, string) {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.got) == 0 {
		t.Fatal("upstream received no request")
	}
	return u.got[len(u.got)-1], u.bodies[len(u.bodies)-1]
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.got)
}

func newServer(t *testing.T, up *upstream, mutate func(*Options)) *Server {
	t.Helper()
	opts := Options{
		Name:    "pets",
		BaseURL: up.srv.URL + "/v1",
		Headers: map[string]string{"X-Api-Key": "secret-key"},
		Version: "test",
	}
	if mutate != nil {
		mutate(&opts)
	}
	s, err := New(loadPetstore(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type rpcResp struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

func rpc(t *testing.T, h http.Handler, body string) (int, rpcResp) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	var r rpcResp
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
			t.Fatalf("invalid JSON response %q: %v", rec.Body.String(), err)
		}
	}
	return rec.Code, r
}

func callTool(t *testing.T, h http.Handler, name string, args map[string]any) (int, rpcResp, callResult) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	code, r := rpc(t, h, string(b))
	var cr callResult
	if len(r.Result) > 0 {
		if err := json.Unmarshal(r.Result, &cr); err != nil {
			t.Fatal(err)
		}
	}
	return code, r, cr
}

func TestInitializeAndToolsList(t *testing.T) {
	s := newServer(t, newUpstream(t), nil)

	code, r := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if code != 200 || r.Error != nil {
		t.Fatalf("initialize: %d %v", code, r.Error)
	}
	var init struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		ServerInfo      struct{ Name string }
	}
	json.Unmarshal(r.Result, &init)
	if init.ProtocolVersion != "2025-03-26" || init.Capabilities["tools"] == nil || init.ServerInfo.Name != "mcpx-openapi/pets" {
		t.Errorf("initialize result = %s", r.Result)
	}
	_, r = rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	json.Unmarshal(r.Result, &init)
	if init.ProtocolVersion != latestProtocol {
		t.Errorf("unknown protocol should negotiate latest, got %q", init.ProtocolVersion)
	}

	_, r = rpc(t, s, `{"jsonrpc":"2.0","id":"abc","method":"tools/list"}`)
	if string(r.ID) != `"abc"` {
		t.Errorf("id not echoed: %s", r.ID)
	}
	var list struct {
		Tools []struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
			Annotations map[string]any `json:"annotations"`
		} `json:"tools"`
	}
	json.Unmarshal(r.Result, &list)
	if len(list.Tools) != 8 || list.Tools[0].InputSchema["type"] != "object" {
		t.Errorf("tools/list = %s", r.Result)
	}
}

func TestProtocolEdges(t *testing.T) {
	s := newServer(t, newUpstream(t), nil)

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)))
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Errorf("notification: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", rec.Code)
	}
	if code, _ := rpc(t, s, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); code != http.StatusBadRequest {
		t.Errorf("batch: %d", code)
	}
	if code, _ := rpc(t, s, `not json`); code != http.StatusBadRequest {
		t.Errorf("garbage: %d", code)
	}
	if _, r := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage"}`); r.Error == nil || r.Error.Code != -32601 {
		t.Errorf("unknown method: %+v", r.Error)
	}
	if _, r := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); r.Error != nil || string(r.Result) != "{}" {
		t.Errorf("ping: %s %v", r.Result, r.Error)
	}
	if _, r, _ := callTool(t, s, "nope", nil); r.Error == nil || r.Error.Code != -32602 {
		t.Errorf("unknown tool: %+v", r.Error)
	}
}

func TestCallMapsPathQueryAndHeaders(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)

	code, r, res := callTool(t, s, "listPets", map[string]any{
		"limit":            10,
		"tags":             []any{"good", "small dog"},
		"ids":              []any{1, 2.5},
		"X-Request-Source": "claude",
	})
	if code != 200 || r.Error != nil || res.IsError {
		t.Fatalf("call failed: %d %+v %+v", code, r.Error, res)
	}
	if res.Content[0].Text != `{"ok":true}` {
		t.Errorf("result text = %q", res.Content[0].Text)
	}
	req, _ := up.last(t)
	if req.Method != http.MethodGet || req.URL.Path != "/v1/pets" {
		t.Errorf("request = %s %s", req.Method, req.URL.Path)
	}
	q := req.URL.Query()
	if q.Get("limit") != "10" || strings.Join(q["tags"], "|") != "good|small dog" || q.Get("ids") != "1,2.5" {
		t.Errorf("query = %v", q)
	}
	if req.Header.Get("X-Request-Source") != "claude" || req.Header.Get("X-Api-Key") != "secret-key" {
		t.Errorf("headers = %v", req.Header)
	}
}

func TestQueryArrayStyles(t *testing.T) {
	// explode is the JSON fragment for the parameter's "explode" field; ""
	// leaves it out of the spec so the style's default applies.
	cases := []struct {
		name    string
		style   string
		explode string
		ids     []any
		wantRaw string
	}{
		{name: "pipeDelimited", style: "pipeDelimited", explode: "false", ids: []any{1, 2}, wantRaw: "ids=1%7C2"},
		{name: "spaceDelimited", style: "spaceDelimited", explode: "false", ids: []any{1, 2}, wantRaw: "ids=1%202"},
		{name: "pipeDelimited explode unset", style: "pipeDelimited", ids: []any{1, 2}, wantRaw: "ids=1%7C2"},
		{name: "spaceDelimited explode unset", style: "spaceDelimited", ids: []any{1, 2}, wantRaw: "ids=1%202"},
		{name: "pipeDelimited explode true", style: "pipeDelimited", explode: "true", ids: []any{1, 2}, wantRaw: "ids=1&ids=2"},
		{name: "spaceDelimited explode true", style: "spaceDelimited", explode: "true", ids: []any{1, 2}, wantRaw: "ids=1&ids=2"},
		{name: "spaceDelimited string with a space", style: "spaceDelimited", explode: "false", ids: []any{"a b", "c+d"}, wantRaw: "ids=a%20b%20c%2Bd"},
		{name: "pipeDelimited empty array", style: "pipeDelimited", explode: "false", ids: []any{}, wantRaw: ""},
		{name: "spaceDelimited empty array", style: "spaceDelimited", ids: []any{}, wantRaw: ""},
		{name: "form explode false empty array", style: "form", explode: "false", ids: []any{}, wantRaw: ""},
		{name: "form explode true empty array", style: "form", explode: "true", ids: []any{}, wantRaw: ""},
		{name: "form explode true", style: "form", explode: "true", ids: []any{1, 2}, wantRaw: "ids=1&ids=2"},
		{name: "form explode unset", style: "form", ids: []any{1, 2}, wantRaw: "ids=1&ids=2"},
		{name: "form explode false", style: "form", explode: "false", ids: []any{1, 2}, wantRaw: "ids=1%2C2"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			explode := ""
			if tc.explode != "" {
				explode = `"explode":` + tc.explode + `,`
			}
			doc := fmt.Sprintf(`{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/items":{"get":{"operationId":"listItems","parameters":[{"name":"ids","in":"query","style":%q,%s"schema":{"type":"array","items":{"type":"string"}}}],"responses":{"200":{"description":"ok"}}}}}}`, tc.style, explode)
			spec, err := Parse([]byte(doc))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			up := newUpstream(t)
			s, err := New(spec, Options{Name: "x", BaseURL: up.srv.URL + "/v1", Version: "test"})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			code, r, res := callTool(t, s, "listItems", map[string]any{"ids": tc.ids})
			if code != 200 || r.Error != nil || res.IsError {
				t.Fatalf("call failed: %d %+v %+v", code, r.Error, res)
			}
			req, _ := up.last(t)
			if req.URL.RawQuery != tc.wantRaw {
				t.Errorf("RawQuery = %q, want %q", req.URL.RawQuery, tc.wantRaw)
			}
		})
	}
}

func TestPathParameterCannotEscapeItsSegment(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)

	_, _, res := callTool(t, s, "getPet", map[string]any{"petId": "a/b?x=1"})
	if res.IsError {
		t.Fatalf("unexpected tool error: %v", res.Content)
	}
	req, _ := up.last(t)
	if req.URL.EscapedPath() != "/v1/pets/a%2Fb%3Fx=1" || req.URL.RawQuery != "" {
		t.Errorf("path escaped wrongly: %s ? %s", req.URL.EscapedPath(), req.URL.RawQuery)
	}

	for _, bad := range []string{"..", ".", ""} {
		before := up.count()
		_, _, res := callTool(t, s, "getPet", map[string]any{"petId": bad})
		if !res.IsError || up.count() != before {
			t.Errorf("petId %q should be rejected without calling upstream", bad)
		}
	}
}

// Shape table: a path value with a "." or ".." part (split on / and \, as
// written or after one percent-decoding) is refused without a request; every
// other value is sent escaped inside its one segment.
func TestPathParameterDotPartShapes(t *testing.T) {
	refuse := []string{"..", ".", "../x", "x/..", "a/../b", "a/./b", "./x", "x/.", "..\\x", "a\\..\\b", "a/..\\b",
		"%2e%2e", "%2E%2E/x", "a/%2e%2e/b", "..%2f", "%2e%2e%5cx", "../../admin/secrets", "a/../../admin?x=1", "/..", "\\..",
		"...", ".. ", " ..", "..;", "..;x=1", "a/..;/b", "..\x00", "x\x01y", "\uff0e\uff0e", "a/\uff0e\uff0e/b", "\uff0f", "\uff3c"}
	pass := []string{"1", "abc", "a/b", "v1.2", "a.b", "a...b", "a..b", "..a", "a..", ".hidden", "%41", "a b", "é", "a/b/c",
		"1.0", "a\\b", "x//y", "-..", "..-", "%2e%2ea", "a%2fb"}
	if len(refuse) < 15 || len(pass) < 15 {
		t.Fatal("shape table too small")
	}
	up := newUpstream(t)
	s := newServer(t, up, nil)
	for _, v := range refuse {
		before := up.count()
		_, _, res := callTool(t, s, "getPet", map[string]any{"petId": v})
		if !res.IsError || up.count() != before {
			t.Errorf("petId %q: want a tool error and no request (error=%v, requests %d -> %d)", v, res.IsError, before, up.count())
		}
	}
	for _, v := range pass {
		before := up.count()
		_, _, res := callTool(t, s, "getPet", map[string]any{"petId": v})
		if res.IsError || up.count() != before+1 {
			t.Errorf("petId %q: want it sent (error=%v: %v)", v, res.IsError, res.Content)
			continue
		}
		req, _ := up.last(t)
		// whatever was sent, the upstream sees one path with no dot segment once decoded
		for _, part := range strings.FieldsFunc(req.URL.Path, func(r rune) bool { return r == '/' }) {
			if part == "." || part == ".." {
				t.Errorf("petId %q reached the upstream as %s", v, req.URL.Path)
			}
		}
	}
}

// Header values: control bytes other than tab are refused as an argument
// error before anything is sent; tab and printable text pass.
func TestHeaderArgumentControlBytes(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)
	bad := []string{"a\x01b", "\x7f", "a\x1fb", "a\rb", "a\nb", "a\x00b", "\x0b", "\x0c", "tail\x08"}
	good := []string{"claude", "a\tb", "with space", "é", "", "x;y=z", "\x80"}
	for _, v := range bad {
		before := up.count()
		code, r, res := callTool(t, s, "listPets", map[string]any{"X-Request-Source": v})
		if code != 200 || r.Error != nil || !res.IsError || up.count() != before || !strings.Contains(res.Content[0].Text, "control characters") {
			t.Errorf("value %q: code=%d err=%v res=%+v requests %d->%d, want the gateway's own argument error and no request", v, code, r.Error, res, before, up.count())
		}
	}
	for _, v := range good {
		before := up.count()
		code, r, res := callTool(t, s, "listPets", map[string]any{"X-Request-Source": v})
		if code != 200 || r.Error != nil || res.IsError || up.count() != before+1 {
			t.Errorf("value %q: code=%d err=%v isError=%v requests %d->%d, want it sent", v, code, r.Error, res.IsError, before, up.count())
		}
	}
}

type failingTransport struct{ calls int }

func (f *failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls++
	return nil, errors.New("refused before any connection")
}

// An error from the HTTP client before any connection was tried is a tool
// error (HTTP 200), not an upstream failure; one after a connection attempt
// still is (the circuit breaker counts only that).
func TestPreflightErrorIsNotAnUpstreamFailure(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)
	s.client = &http.Client{Transport: &failingTransport{}}
	code, r, res := callTool(t, s, "listPets", nil)
	if code != 200 || r.Error != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "request not sent") {
		t.Errorf("pre-flight error: code=%d err=%+v res=%+v", code, r.Error, res)
	}
	dead := newServer(t, up, func(o *Options) { o.BaseURL = "http://127.0.0.1:1/v1" })
	if code, r, _ := callTool(t, dead, "listPets", nil); code != http.StatusBadGateway || r.Error == nil {
		t.Errorf("connection refused must still be an upstream failure: %d %+v", code, r.Error)
	}
}

func TestInjectedHeadersWinOverArguments(t *testing.T) {
	up := newUpstream(t)
	doc := `{"openapi":"3.1.0","paths":{"/x":{"get":{"operationId":"x","parameters":[
	  {"name":"X-Api-Key","in":"header","schema":{"type":"string"}}]}}}}`
	spec, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(spec, Options{BaseURL: up.srv.URL, Headers: map[string]string{"X-Api-Key": "real"}})
	if err != nil {
		t.Fatal(err)
	}
	callTool(t, s, "x", map[string]any{"X-Api-Key": "attacker"})
	if req, _ := up.last(t); req.Header.Get("X-Api-Key") != "real" {
		t.Errorf("argument overrode injected credential: %q", req.Header.Get("X-Api-Key"))
	}
	if _, _, res := callTool(t, s, "x", map[string]any{"X-Api-Key": "a\r\nEvil: 1"}); !res.IsError {
		t.Error("CRLF in a header argument must be rejected")
	}
}

func TestFlatBodyAndBodyArgument(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)

	_, _, res := callTool(t, s, "createPet", map[string]any{"name": "Rex", "species": "dog"})
	if res.IsError {
		t.Fatalf("createPet: %v", res.Content)
	}
	req, body := up.last(t)
	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" {
		t.Errorf("request = %s %s", req.Method, req.Header.Get("Content-Type"))
	}
	var got map[string]any
	json.Unmarshal([]byte(body), &got)
	if got["name"] != "Rex" || got["species"] != "dog" || len(got) != 2 {
		t.Errorf("body = %s", body)
	}

	_, _, res = callTool(t, s, "replacePets", map[string]any{"body": []any{map[string]any{"name": "A"}}})
	if res.IsError {
		t.Fatalf("replacePets: %v", res.Content)
	}
	req, body = up.last(t)
	if req.Method != http.MethodPut || body != `[{"name":"A"}]` {
		t.Errorf("replacePets sent %s %s", req.Method, body)
	}

	_, _, res = callTool(t, s, "patch_pets_petId", map[string]any{"petId": "7", "name": "B"})
	req, _ = up.last(t)
	if res.IsError || req.Header.Get("Content-Type") != "application/merge-patch+json" {
		t.Errorf("patch content type = %q (%v)", req.Header.Get("Content-Type"), res.Content)
	}
}

func TestArgumentValidation(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)
	cases := map[string]struct {
		tool string
		args map[string]any
		want string
	}{
		"missing path param":  {"getPet", map[string]any{}, `missing required argument "petId"`},
		"missing body":        {"replacePets", map[string]any{}, `missing required argument "body"`},
		"unknown arg":         {"getPet", map[string]any{"petId": "1", "colour": "red"}, "unknown argument(s): colour"},
		"object in path":      {"getPet", map[string]any{"petId": map[string]any{}}, "expected a string"},
		"nested array query":  {"listPets", map[string]any{"tags": []any{[]any{"x"}}}, "expected a string"},
		"cookie not an input": {"listPets", map[string]any{"session": "s"}, "unknown argument(s): session"},
	}
	before := up.count()
	for name, c := range cases {
		code, r, res := callTool(t, s, c.tool, c.args)
		if code != 200 || r.Error != nil || !res.IsError || !strings.Contains(res.Content[0].Text, c.want) {
			t.Errorf("%s: code=%d err=%+v result=%+v", name, code, r.Error, res)
		}
	}
	if up.count() != before {
		t.Error("invalid calls must not reach the upstream API")
	}
}

func TestUpstreamErrors(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)

	// 4xx: a tool error the model can act on.
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"no such pet"}`))
	}
	code, r, res := callTool(t, s, "getPet", map[string]any{"petId": "9"})
	if code != 200 || r.Error != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "HTTP 404") || !strings.Contains(res.Content[0].Text, "no such pet") {
		t.Errorf("404 handling: %d %+v %+v", code, r.Error, res)
	}

	// 5xx: a backend failure, surfaced as 502 so the circuit breaker sees it.
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("down for maintenance"))
	}
	code, r, _ = callTool(t, s, "getPet", map[string]any{"petId": "9"})
	if code != http.StatusBadGateway || r.Error == nil || !strings.Contains(r.Error.Message, "HTTP 503") {
		t.Errorf("503 handling: %d %+v", code, r.Error)
	}

	// Unreachable API.
	dead := newServer(t, up, func(o *Options) { o.BaseURL = "http://127.0.0.1:1/v1" })
	code, r, _ = callTool(t, dead, "listPets", nil)
	if code != http.StatusBadGateway || r.Error == nil || !strings.Contains(r.Error.Message, "upstream API request failed") {
		t.Errorf("unreachable: %d %+v", code, r.Error)
	}
	if strings.Contains(r.Error.Message, "127.0.0.1:1/v1/pets") {
		t.Errorf("error leaks the request URL: %q", r.Error.Message)
	}
}

func TestTimeout(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}
	s := newServer(t, up, func(o *Options) { o.Timeout = 50 * time.Millisecond })
	code, r, _ := callTool(t, s, "listPets", nil)
	if code != http.StatusBadGateway || r.Error == nil {
		t.Errorf("timeout: %d %+v", code, r.Error)
	}
}

func TestResponseTruncation(t *testing.T) {
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat("x", 100))) }
	s := newServer(t, up, func(o *Options) { o.MaxResponseBytes = 10 })
	_, _, res := callTool(t, s, "listPets", nil)
	text := res.Content[0].Text
	if !strings.HasPrefix(text, strings.Repeat("x", 10)+"\n\n[mcpx: response truncated to 10 bytes]") {
		t.Errorf("truncation: %q", text)
	}
}

func TestCrossHostRedirectNotFollowed(t *testing.T) {
	var leaked sync.Map
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store("key", r.Header.Get("X-Api-Key"))
	}))
	defer evil.Close()
	up := newUpstream(t)
	up.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/pets" {
			http.Redirect(w, r, "/v1/pets/moved", http.StatusFound) // same host: followed
			return
		}
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound) // other host: not followed
	}
	s := newServer(t, up, nil)
	_, _, res := callTool(t, s, "listPets", nil)
	if !res.IsError || !strings.Contains(res.Content[0].Text, "HTTP 302") {
		t.Errorf("cross-host redirect should come back as a 302 tool error: %+v", res)
	}
	if req, _ := up.last(t); req.URL.Path != "/v1/pets/moved" {
		t.Errorf("same-host redirect not followed: %s", req.URL.Path)
	}
	if _, ok := leaked.Load("key"); ok {
		t.Error("credentials were sent to a redirect target on another host")
	}
}

func TestNewValidatesBaseURL(t *testing.T) {
	spec := loadPetstore(t)
	for _, bad := range []string{"", "/relative", "ftp://x.example.com", "://"} {
		if _, err := New(spec, Options{BaseURL: bad}); err == nil {
			t.Errorf("base url %q should be rejected", bad)
		}
	}
}

func TestProbe(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)
	up.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) }
	if err := s.Probe(context.Background()); err != nil {
		t.Errorf("a 404 still proves the API is up: %v", err)
	}
	up.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
	if err := s.Probe(context.Background()); err == nil {
		t.Error("5xx should fail the probe")
	}
	dead := newServer(t, up, func(o *Options) { o.BaseURL = "http://127.0.0.1:1" })
	if err := dead.Probe(context.Background()); err == nil {
		t.Error("unreachable API should fail the probe")
	}
}

// TestHandlerTransportBehindReverseProxy mirrors how the gateway mounts the
// server: an httputil.ReverseProxy whose transport invokes it in-process.
func TestHandlerTransportBehindReverseProxy(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)
	target, _ := url.Parse("http://openapi.internal")
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = HandlerTransport{Handler: s}

	code, r, res := callTool(t, rp, "getPet", map[string]any{"petId": "42"})
	if code != 200 || r.Error != nil || res.IsError {
		t.Fatalf("via reverse proxy: %d %+v %+v", code, r.Error, res)
	}
	if req, _ := up.last(t); req.URL.Path != "/v1/pets/42" {
		t.Errorf("upstream path = %s", req.URL.Path)
	}

	up.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	if code, _, _ := callTool(t, rp, "getPet", map[string]any{"petId": "42"}); code != http.StatusBadGateway {
		t.Errorf("upstream failure status not propagated through the proxy: %d", code)
	}
}

func specWith(t *testing.T, path string) *Spec {
	t.Helper()
	sp, err := Parse([]byte(`{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"` + path + `":{"get":{"operationId":"get","parameters":[
	  {"name":"a","in":"path","required":true,"schema":{"type":"string"}},
	  {"name":"b","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

// Two layers refuse a dot segment and each must be needed by some input:
// a value that is a dot segment by itself (per-value check), and values that
// are harmless alone but join into one through the template (final path check).
func TestPathLayersEachNeeded(t *testing.T) {
	up := newUpstream(t)
	joined := func(path string, a, b string) bool { // true = refused without a request
		s, err := New(specWith(t, path), Options{Name: "x", BaseURL: up.srv.URL + "/v1", Version: "t"})
		if err != nil {
			t.Fatal(err)
		}
		before := up.count()
		_, _, res := callTool(t, s, "get", map[string]any{"a": a, "b": b})
		return res.IsError && up.count() == before
	}
	for _, c := range []struct {
		path, a, b string
		refused    bool
	}{
		{"/d/{a}.{b}", "x/", "/", true},   // x/ + . + /  -> x/./  (only the final check sees it)
		{"/d/{a}{b}", "x/.", "./y", true}, // x/. + ./y   -> x/../y
		{"/d/{a}{b}", "x/", "..", true},   // ".." alone is refused per value
		{"/d/{a}/{b}", "x", "ok", false},
		{"/d/{a}.{b}", "x", "y", false},
		{"/d/{a}.{b}", "x/", "y", false},
	} {
		if got := joined(c.path, c.a, c.b); got != c.refused {
			t.Errorf("%s with a=%q b=%q: refused=%v, want %v", c.path, c.a, c.b, got, c.refused)
		}
	}
}

// Replies to a call that never reached the API carry NotSentHeader, so the
// gateway can tell them from the API answering; a call that was sent does not.
func TestNotSentMarker(t *testing.T) {
	up := newUpstream(t)
	s := newServer(t, up, nil)
	call := func(body string) http.Header {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		return rec.Header()
	}
	mk := func(name, args string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
	}
	for name, body := range map[string]string{
		"unknown tool":     mk("nope", `{}`),
		"bad params":       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"x"}`,
		"dot segment":      mk("getPet", `{"petId":".."}`),
		"missing argument": mk("getPet", `{}`),
	} {
		if call(body).Get(NotSentHeader) == "" {
			t.Errorf("%s: no marker", name)
		}
	}
	if h := call(mk("getPet", `{"petId":"1"}`)); h.Get(NotSentHeader) != "" {
		t.Error("a call that was sent is marked")
	}
	up.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }
	if h := call(mk("getPet", `{"petId":"1"}`)); h.Get(NotSentHeader) != "" {
		t.Error("an API 404 is marked as not sent")
	}
}

// orderSpec lists paths out of sorted order and gives /m several methods, also
// out of the fixed method order.
const orderSpec = `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{
 "/zeta":{"get":{"operationId":"zeta_get","responses":{"200":{"description":"ok"}}}},
 "/mid":{
  "trace":{"operationId":"mid_trace","responses":{"200":{"description":"ok"}}},
  "patch":{"operationId":"mid_patch","responses":{"200":{"description":"ok"}}},
  "head":{"operationId":"mid_head","responses":{"200":{"description":"ok"}}},
  "options":{"operationId":"mid_options","responses":{"200":{"description":"ok"}}},
  "delete":{"operationId":"mid_delete","responses":{"200":{"description":"ok"}}},
  "post":{"operationId":"mid_post","responses":{"200":{"description":"ok"}}},
  "put":{"operationId":"mid_put","responses":{"200":{"description":"ok"}}},
  "get":{"operationId":"mid_get","responses":{"200":{"description":"ok"}}}},
 "/alpha":{"post":{"operationId":"alpha_post","responses":{"200":{"description":"ok"}}},"get":{"operationId":"alpha_get","responses":{"200":{"description":"ok"}}}},
 "/beta":{"get":{"operationId":"beta_get","responses":{"200":{"description":"ok"}}}}
}}`

// The 2026-07-28 tools page says servers SHOULD list tools in a deterministic
// order: https://modelcontextprotocol.io/specification/2026-07-28/server/tools#capabilities
// Tools come out in sorted path order, then get, put, post, delete, options,
// head, patch, trace, and the tools/list body is the same on every build.
func TestToolsListOrderIsDeterministic(t *testing.T) {
	want := []string{
		"alpha_get", "alpha_post", "beta_get",
		"mid_get", "mid_put", "mid_post", "mid_delete", "mid_options", "mid_head", "mid_patch", "mid_trace",
		"zeta_get",
	}
	var first string
	for i := 0; i < 20; i++ {
		spec, err := Parse([]byte(orderSpec))
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(spec, Options{Name: "o", BaseURL: "http://127.0.0.1:1"})
		if err != nil {
			t.Fatal(err)
		}
		_, r := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		var res struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(r.Result, &res); err != nil {
			t.Fatal(err)
		}
		got := make([]string, len(res.Tools))
		for j, tl := range res.Tools {
			got[j] = tl.Name
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("build %d: tools/list order = %v, want %v", i, got, want)
		}
		if i == 0 {
			first = string(r.Result)
		} else if string(r.Result) != first {
			t.Fatalf("build %d: tools/list body differs from build 0", i)
		}
	}
}

// The base url is cleaned in New's errors, also when it has no scheme or does
// not parse (#368).
func TestNewBaseURLErrorsHaveNoSecrets(t *testing.T) {
	for _, raw := range []string{
		"//SECRETUSER:SECRETPW@h.example/x?t=SECRETTOK",
		"SECRETUSER:SECRETPW@h.example",
		"ftp://SECRETUSER:SECRETPW@h.example/x?t=SECRETTOK",
		"http://SECRETUSER:SECRETPW/x@h.example:1",
	} {
		_, err := New(&Spec{}, Options{BaseURL: raw})
		if err == nil {
			t.Fatalf("%q: expected an error", raw)
		}
		for _, s := range []string{"SECRETPW", "SECRETTOK", "SECRETUSER"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%q: error leaks %q: %v", raw, s, err)
			}
		}
	}
}
