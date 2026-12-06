package proxy_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

func eq(s string) *string { return &s }

// failClosedPolicy denies rm and constrains read_file's path argument.
func failClosedPolicy() *config.Policy {
	return &config.Policy{
		DenyTools: []string{"rm"},
		ToolRules: map[string]config.ToolRule{
			"read_file": {Args: map[string]config.ArgRule{"path": {Equals: eq("/safe")}}},
		},
	}
}

// Policy must never be skipped because a request could not be read the way
// the backend might read it. Each body is refused with 400 and a JSON-RPC
// error, before the backend, with inspection off and on (#50).
func TestGateway_PolicyFailsClosed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"echo":`+string(mustJSON(string(b)))+`}}`)
	}))
	t.Cleanup(srv.Close)

	bodies := map[string]string{
		// (a) tools/call params that cannot be parsed
		"arguments array":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":["x"]}}`,
		"arguments string": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":"x"}}`,
		"arguments number": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":5}}`,
		"name number":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":5}}`,
		"name array":       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["rm"]}}`,
		"params missing":   `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		"params string":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"rm"}`,
		"params array":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}`,
		"params null":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}`,
		"name missing":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`,
		// (b) ambiguous top-level keys and batches
		"Params variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"},"Params":{"name":"read_file"}}`,
		"params duplicate": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"},"params":{"name":"rm"}}`,
		"Method variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call","params":{"name":"rm"}}`,
		"method duplicate": `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call","params":{"name":"rm"}}`,
		"ID variant":       `{"jsonrpc":"2.0","id":1,"ID":2,"method":"tools/call","params":{"name":"rm"}}`,
		"JSONRPC variant":  `{"jsonrpc":"2.0","JSONRPC":"1.0","id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"batch":            `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}]`,
		"batch of pings":   `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		"trailing object":  `{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rm"}}`,
		"bom":              "\xef\xbb\xbf" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`,
		// (c) argument keys that collide once case is ignored
		"argument case variant":                       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/safe","Path":"/etc/shadow"}}}`,
		"argument case variant ci":                    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"PATH":"/etc/shadow","path":"/safe"}}}`,
		"argument case variant on tool without rules": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"other","arguments":{"a":1,"A":2}}}`,
		"argument duplicate":                          `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/shadow","path":"/safe"}}}`,
	}
	modes := map[string]func() *config.InspectionConfig{
		"inspection off": func() *config.InspectionConfig { return nil },
		"inspection on":  func() *config.InspectionConfig { return &config.InspectionConfig{} },
	}
	for mode, insp := range modes {
		for name, body := range bodies {
			t.Run(mode+"/"+name, func(t *testing.T) {
				hits.Store(0)
				im := integrity.ModeOff
				if insp() != nil {
					im = integrity.ModeEnforce
				}
				gw := newGateway(t, srv.URL, failClosedPolicy(), insp(), im)
				rec := post(gw, body)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
				}
				var resp mcp.Response
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error == nil {
					t.Errorf("want JSON-RPC error, got %q", rec.Body.String())
				}
				if hits.Load() != 0 {
					t.Error("request reached the backend")
				}
			})
		}
	}
}

// Legitimate traffic is unaffected, with a policy configured and with
// inspection on or off.
func TestGateway_PolicyAllowsLegitimateTraffic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		id := mcp.RawID(b)
		if len(id) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(id)+`,"result":{"tools":[]}}`)
	}))
	t.Cleanup(srv.Close)
	bodies := map[string]string{
		"initialize":              `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`,
		"notification":            `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		"ping":                    `{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		"tools/list":              `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		"tools/call object args":  `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/safe"}}}`,
		"tools/call null args":    `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"other","arguments":null}}`,
		"tools/call absent args":  `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"other"}}`,
		"tools/call empty args":   `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"other","arguments":{}}}`,
		"tools/call unicode":      `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"other","arguments":{"q":"héllo wörld 日本語 😀","é":1,"É2":2}}}`,
		"tools/call nested keys":  `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"other","arguments":{"o":{"a":1,"A":2}}}}`,
		"leading whitespace":      "  \n" + `{"jsonrpc":"2.0","id":10,"method":"ping"}`,
		"client result":           `{"jsonrpc":"2.0","id":11,"result":{"roots":[]}}`,
		"params with other cases": `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"other","_meta":{"progressToken":1}}}`,
	}
	for _, mode := range []string{"inspection off", "inspection on"} {
		for name, body := range bodies {
			t.Run(mode+"/"+name, func(t *testing.T) {
				var insp *config.InspectionConfig
				im := integrity.ModeOff
				if mode == "inspection on" {
					insp, im = &config.InspectionConfig{}, integrity.ModeEnforce
				}
				gw := newGateway(t, srv.URL, failClosedPolicy(), insp, im)
				rec := post(gw, body)
				if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
					t.Fatalf("status = %d, want 200/202: %s", rec.Code, rec.Body.String())
				}
			})
		}
	}
	// A denied tool is still denied (403), not 400, when the call is well formed.
	gw := newGateway(t, srv.URL, failClosedPolicy(), nil, integrity.ModeOff)
	rec := post(gw, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":{"x":1}}}`)
	if rec.Code != http.StatusForbidden {
		t.Errorf("denied tool: status = %d, want 403", rec.Code)
	}
}

// With no policy and no inspection the gateway makes no content decision, so
// requests pass through unchanged.
func TestGateway_NoPolicyNoInspectionUnchanged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	gw := newGateway(t, srv.URL, nil, nil, integrity.ModeOff)
	for name, body := range map[string]string{
		"batch":         `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		"arguments str": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":"y"}}`,
		"Method":        `{"jsonrpc":"2.0","id":1,"Method":"ping"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if rec := post(gw, body); rec.Code != http.StatusOK {
				t.Errorf("status = %d, want 200", rec.Code)
			}
		})
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
