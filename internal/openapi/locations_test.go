package openapi

import (
	"net/http"
	"sort"
	"strings"
	"testing"
)

func locSpec(params string, extra string) string {
	return `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/items/{id}":{"get":{"operationId":"getItem","parameters":[` +
		params + `]` + extra + `,"responses":{"200":{"description":"ok"}}}}}}`
}

const (
	pPath   = `{"name":"id","in":"path","required":true,"schema":{"type":"string"}}`
	pQuery  = `{"name":"id","in":"query","schema":{"type":"string"}}`
	pHeader = `{"name":"id","in":"header","schema":{"type":"string"}}`
)

func buildLoc(t *testing.T, doc string) ([]*Tool, error) {
	t.Helper()
	s, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return s.BuildTools(Filter{})
}

func argNamesOf(t *testing.T, tl *Tool) []string {
	var out []string
	for k := range props(t, tl) {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestSameNameInPathAndQueryLoads(t *testing.T) {
	tools, err := buildLoc(t, locSpec(pPath+","+pQuery, ""))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(argNamesOf(t, tools[0]), ",")
	if got != "id,query_id" {
		t.Errorf("args = %s, want id,query_id", got)
	}
	if r := strings.Join(required(tools[0]), ","); r != "id" {
		t.Errorf("required = %s, want id", r)
	}
}

func TestSameNameCallSendsEachValueToItsLocation(t *testing.T) {
	up := newUpstream(t)
	s, err := New(mustParse(t, locSpec(pPath+","+pQuery+","+pHeader, "")), Options{Name: "x", BaseURL: up.srv.URL + "/v1", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	code, r, res := callTool(t, s, "getItem", map[string]any{"id": "P1", "query_id": "Q2", "header_id": "H3"})
	if code != 200 || r.Error != nil || res.IsError {
		t.Fatalf("call failed: %d %+v %+v", code, r.Error, res)
	}
	req, _ := up.last(t)
	if req.URL.Path != "/v1/items/P1" {
		t.Errorf("path = %s", req.URL.Path)
	}
	if got := req.URL.Query(); got.Get("id") != "Q2" || len(got) != 1 {
		t.Errorf("query = %v", got)
	}
	if req.Header.Get("Id") != "H3" {
		t.Errorf("header id = %q", req.Header.Get("Id"))
	}
	// The wire name never leaks the renamed argument.
	if req.URL.Query().Get("query_id") != "" || req.Header.Get("Header_id") != "" {
		t.Error("renamed argument names reached the wire")
	}
	// Omitting an optional renamed argument is fine.
	if code, r, res = callTool(t, s, "getItem", map[string]any{"id": "P9"}); code != 200 || r.Error != nil || res.IsError {
		t.Fatalf("call failed: %d %+v %+v", code, r.Error, res)
	}
	req, _ = up.last(t)
	if req.URL.Path != "/v1/items/P9" || req.URL.RawQuery != "" || req.Header.Get("Id") != "" {
		t.Errorf("request = %s ?%s %v", req.URL.Path, req.URL.RawQuery, req.Header)
	}
	// An unrenamed spelling of a renamed argument is unknown.
	if _, r, res = callTool(t, s, "getItem", map[string]any{"id": "P", "header_id": "h", "x": 1}); r.Error == nil && !res.IsError {
		t.Error("unknown argument accepted")
	}
}

func mustParse(t *testing.T, doc string) *Spec {
	t.Helper()
	s, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSameNameHeaderAndQuery(t *testing.T) {
	tools, err := buildLoc(t, `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/x":{"get":{"operationId":"x","parameters":[`+
		`{"name":"id","in":"header","schema":{"type":"string"}},{"name":"id","in":"query","schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	// query beats header for the plain name.
	if got := strings.Join(argNamesOf(t, tools[0]), ","); got != "header_id,id" {
		t.Errorf("args = %s, want header_id,id", got)
	}
	up := newUpstream(t)
	srv, err := New(mustParse(t, `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/x":{"get":{"operationId":"x","parameters":[`+
		`{"name":"id","in":"header","schema":{"type":"string"}},{"name":"id","in":"query","schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}`),
		Options{Name: "x", BaseURL: up.srv.URL, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	callTool(t, srv, "x", map[string]any{"id": "Q", "header_id": "H"})
	req, _ := up.last(t)
	if req.URL.Query().Get("id") != "Q" || req.Header.Get("Id") != "H" || req.Method != http.MethodGet {
		t.Errorf("query=%v header=%v", req.URL.Query(), req.Header)
	}
}

func TestSameNameNamingIgnoresParameterOrder(t *testing.T) {
	a, err := buildLoc(t, locSpec(pPath+","+pQuery+","+pHeader, ""))
	if err != nil {
		t.Fatal(err)
	}
	b, err := buildLoc(t, locSpec(pHeader+","+pQuery+","+pPath, ""))
	if err != nil {
		t.Fatal(err)
	}
	ga, gb := strings.Join(argNamesOf(t, a[0]), ","), strings.Join(argNamesOf(t, b[0]), ",")
	if ga != gb || ga != "header_id,id,query_id" {
		t.Errorf("a=%s b=%s", ga, gb)
	}
}

func TestSameNameGeneratedNameClashStillErrors(t *testing.T) {
	_, err := buildLoc(t, locSpec(pPath+","+pQuery+`,{"name":"query_id","in":"query","schema":{"type":"string"}}`, ""))
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{`"query_id"`, `query parameter "id"`, `query parameter "query_id"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %s", err, want)
		}
	}
}

func TestSameNameBodyClashStillErrors(t *testing.T) {
	// A parameter literally named "body" next to a non-flattened body.
	_, err := buildLoc(t, `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/x":{"post":{"operationId":"x","parameters":[`+
		`{"name":"body","in":"query","schema":{"type":"string"}},{"name":"body","in":"header","schema":{"type":"string"}}],`+
		`"requestBody":{"content":{"application/json":{"schema":{"type":"array"}}}},"responses":{"200":{"description":"ok"}}}}}}`)
	if err == nil || !strings.Contains(err.Error(), "body") {
		t.Errorf("err = %v", err)
	}
}

func TestSameNameBodyFieldMatchingGeneratedArgErrors(t *testing.T) {
	_, err := buildLoc(t, `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/x/{id}":{"post":{"operationId":"x","parameters":[`+
		pPath+","+pQuery+`],"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"query_id":{"type":"string"},"amount":{"type":"number"}}}}}},`+
		`"responses":{"200":{"description":"ok"}}}}}}`)
	if err == nil || !strings.Contains(err.Error(), `"query_id"`) || !strings.Contains(err.Error(), "request body field") {
		t.Fatalf("err = %v, want a clash between query_id and the body field", err)
	}
}
