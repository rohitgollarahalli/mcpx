package proxy_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/breaker"
)

const headerSpec = `{
  "openapi": "3.1.0",
  "info": {"title": "H", "version": "1"},
  "paths": {
    "/things/{id}": {
      "get": {"operationId": "getThing",
        "parameters": [
          {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}},
          {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}]}
    }
  }
}`

// Arguments the gateway refuses (control bytes in a header value, a dot part
// in a path value) never reach the API and never count toward the circuit
// breaker; real outages still do.
func TestOpenAPI_BadArgumentsDoNotOpenTheBreaker(t *testing.T) {
	api := newRestAPI(t)
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2, Cooldown: time.Minute}, true)
	sc := openapiServer(t, api)
	p := filepath.Join(t.TempDir(), "h.json")
	if err := os.WriteFile(p, []byte(headerSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	sc.OpenAPI.Spec = p
	gw := openapiGateway(t, sc, gwOpts{breaker: bm})

	for _, args := range []string{`{"id":"1","X-Trace":"a\u0001b"}`, `{"id":"1","X-Trace":"\u007f"}`, `{"id":"../admin"}`,
		`{"id":"a/../b"}`, `{"id":"1","X-Trace":"x\ny"}`, `{"id":"..\\x"}`} {
		rec := gwCall(gw, "getThing", args)
		if _, isErr := toolResult(t, rec); !isErr || rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d, isError %v, want a tool error with 200", args, rec.Code, isErr)
		}
	}
	if api.calls.Load() != 0 {
		t.Fatalf("refused arguments reached the API %d times", api.calls.Load())
	}
	if rec := gwCall(gw, "getThing", `{"id":"ok"}`); rec.Code != http.StatusOK {
		t.Fatalf("a good call after six bad ones = %d: %s", rec.Code, rec.Body.String())
	}
	api.status.Store(http.StatusServiceUnavailable)
	for i := 0; i < 2; i++ {
		gwCall(gw, "getThing", `{"id":"x"}`)
	}
	if rec := gwCall(gw, "getThing", `{"id":"x"}`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("real upstream failures should open the breaker: %d", rec.Code)
	}
}
