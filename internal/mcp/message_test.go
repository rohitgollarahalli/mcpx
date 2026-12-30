package mcp_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

func TestParseRequest_ToolsCall(t *testing.T) {
	raw := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/test.txt"}}}`
	req, err := mcp.ParseRequest([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.Method != mcp.MethodToolsCall {
		t.Fatalf("expected tools/call, got %s", req.Method)
	}
	if req.ID != float64(1) {
		t.Fatalf("expected id 1, got %v", req.ID)
	}
}

func TestParseRequest_EmptyMethod(t *testing.T) {
	raw := `{"jsonrpc":"2.0","id":1}`
	req, err := mcp.ParseRequest([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req != nil {
		t.Fatal("expected nil for request with empty method")
	}
}

func TestParseRequest_InvalidJSON(t *testing.T) {
	_, err := mcp.ParseRequest([]byte("{invalid json"))
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestParseRequest_AllMethods(t *testing.T) {
	methods := []string{
		mcp.MethodToolsCall, mcp.MethodToolsList, mcp.MethodInitialize,
		mcp.MethodPing, mcp.MethodResourceRead, mcp.MethodResourceList,
		mcp.MethodPromptGet, mcp.MethodPromptList,
	}
	for _, m := range methods {
		raw, _ := json.Marshal(mcp.Request{JSONRPC: "2.0", ID: 1, Method: m})
		req, err := mcp.ParseRequest(raw)
		if err != nil {
			t.Fatalf("error parsing %s: %v", m, err)
		}
		if req.Method != m {
			t.Fatalf("expected %s, got %s", m, req.Method)
		}
	}
}

func TestParseToolCall_ValidCall(t *testing.T) {
	params := mcp.ToolCallParams{Name: "read_file", Arguments: map[string]any{"path": "/tmp"}}
	data, _ := json.Marshal(params)
	req := &mcp.Request{JSONRPC: "2.0", ID: 1, Method: mcp.MethodToolsCall, Params: data}

	tc, err := mcp.ParseToolCall(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tc.Name != "read_file" {
		t.Fatalf("expected read_file, got %s", tc.Name)
	}
	if tc.Arguments["path"] != "/tmp" {
		t.Fatalf("expected /tmp argument, got %v", tc.Arguments["path"])
	}
}

func TestParseToolCall_NonToolsCallReturnsNil(t *testing.T) {
	req := &mcp.Request{JSONRPC: "2.0", ID: 1, Method: mcp.MethodToolsList}
	tc, err := mcp.ParseToolCall(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tc != nil {
		t.Fatal("expected nil for non-tools/call method")
	}
}

func TestParseToolCall_NoArguments(t *testing.T) {
	params := mcp.ToolCallParams{Name: "list_files"}
	data, _ := json.Marshal(params)
	req := &mcp.Request{JSONRPC: "2.0", ID: 1, Method: mcp.MethodToolsCall, Params: data}

	tc, err := mcp.ParseToolCall(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tc.Name != "list_files" {
		t.Fatalf("expected list_files, got %s", tc.Name)
	}
}

func TestNewErrorResponse(t *testing.T) {
	resp := mcp.NewErrorResponse(42, -32600, "access denied")

	if resp.JSONRPC != "2.0" {
		t.Fatalf("expected jsonrpc 2.0, got %s", resp.JSONRPC)
	}
	if resp.ID != 42 {
		t.Fatalf("expected id 42, got %v", resp.ID)
	}
	if resp.Error == nil {
		t.Fatal("expected error field to be set")
	}
	if resp.Error.Code != -32600 {
		t.Fatalf("expected code -32600, got %d", resp.Error.Code)
	}
	if resp.Error.Message != "access denied" {
		t.Fatalf("expected 'access denied', got %s", resp.Error.Message)
	}
}

func TestNewErrorResponse_Serialization(t *testing.T) {
	resp := mcp.NewErrorResponse(1, -32601, "method not found")
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}

	var parsed mcp.Response
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	if parsed.Error.Code != -32601 {
		t.Fatalf("round-trip failed: expected -32601, got %d", parsed.Error.Code)
	}
}

func TestParseRequest_Notification(t *testing.T) {
	// Notifications have no ID
	raw := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	req, err := mcp.ParseRequest([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req == nil {
		t.Fatal("expected non-nil request for notification")
	}
	if req.Method != "notifications/initialized" {
		t.Fatalf("expected notifications/initialized, got %s", req.Method)
	}
}

func TestParseToolCall_NumbersKeepExactText(t *testing.T) {
	req := &mcp.Request{JSONRPC: "2.0", ID: 1, Method: mcp.MethodToolsCall,
		Params: json.RawMessage(`{"name":"t","arguments":{"n":9007199254740993,"m":1.0e2}}`)}
	tc, err := mcp.ParseToolCall(req)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"n": "9007199254740993", "m": "1.0e2"} {
		n, ok := tc.Arguments[k].(json.Number)
		if !ok || string(n) != want {
			t.Errorf("argument %q = %#v, want json.Number(%q)", k, tc.Arguments[k], want)
		}
	}
}

func TestParseToolCall_TrailingDataIsError(t *testing.T) {
	for _, params := range []string{`{"name":"t"} {}`, `{"name":"t"}}`, `{"name":"t"} x`} {
		req := &mcp.Request{JSONRPC: "2.0", ID: 1, Method: mcp.MethodToolsCall, Params: json.RawMessage(params)}
		if _, err := mcp.ParseToolCall(req); err == nil {
			t.Errorf("params %q must be an error", params)
		}
	}
}

func TestKnownMethod(t *testing.T) {
	for _, m := range []string{"tools/call", "initialize", "notifications/initialized"} {
		if !mcp.KnownMethod(m) {
			t.Errorf("%q should be known", m)
		}
	}
	for _, m := range []string{"", "evil/1", "TOOLS/CALL", "tools/call "} {
		if mcp.KnownMethod(m) {
			t.Errorf("%q should not be known", m)
		}
	}
}

// Expectations come from the admission rules, not from the parser's internal
// branches. Invalid messages require a slot conservatively; that is not a
// claim that the gateway should accept or execute them.
func TestRequiresInFlightSlot(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"empty", "", false},
		{"whitespace", " \t\r\n", false},
		{"call with id", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"example"}}`, true},
		{"call without id", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"example"}}`, true},
		{"ping with id", `{"jsonrpc":"2.0","id":7,"method":"ping"}`, true},
		{"ping without id", `{"jsonrpc":"2.0","method":"ping"}`, true},
		{"initialize with id", `{"jsonrpc":"2.0","id":7,"method":"initialize"}`, true},
		{"initialize without id", `{"jsonrpc":"2.0","method":"initialize"}`, true},
		{"unknown method without id", `{"jsonrpc":"2.0","method":"custom/run"}`, true},
		{"request zero id", `{"jsonrpc":"2.0","id":0,"method":"tools/call"}`, true},
		{"request empty string id", `{"jsonrpc":"2.0","id":"","method":"tools/call"}`, true},
		{"notification with id", `{"jsonrpc":"2.0","id":7,"method":"notifications/cancelled"}`, true},
		{"notification zero id", `{"jsonrpc":"2.0","id":0,"method":"notifications/cancelled"}`, true},
		{"notification empty string id", `{"jsonrpc":"2.0","id":"","method":"notifications/cancelled"}`, true},
		{"cancellation notification", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`, false},
		{"progress notification", `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p","progress":1}}`, false},
		{"custom notification", `{"jsonrpc":"2.0","method":"notifications/custom"}`, false},
		{"result string id", `{"jsonrpc":"2.0","id":"server-1","result":{}}`, false},
		{"result numeric id", `{"jsonrpc":"2.0","id":7,"result":{}}`, false},
		{"result zero id", `{"jsonrpc":"2.0","id":0,"result":{}}`, false},
		{"result empty string id", `{"jsonrpc":"2.0","id":"","result":{}}`, false},
		{"result large numeric id", `{"jsonrpc":"2.0","id":9007199254740993,"result":{}}`, false},
		{"null result", `{"jsonrpc":"2.0","id":7,"result":null}`, false},
		{"error response", `{"jsonrpc":"2.0","id":"server-1","error":{"code":-32602,"message":"invalid params"}}`, false},
		{"response contains request", `{"jsonrpc":"2.0","id":7,"result":{"method":"tools/call","id":8,"params":{"name":"example"}}}`, false},
		{"notification contains request", `{"jsonrpc":"2.0","method":"notifications/custom","params":{"method":"tools/call","id":8}}`, false},
		{"notification wrong prefix case", `{"jsonrpc":"2.0","method":"Notifications/cancelled"}`, true},
		{"notification embedded prefix", `{"jsonrpc":"2.0","method":"other/notifications/cancelled"}`, true},
		{"notification missing slash", `{"jsonrpc":"2.0","method":"notifications"}`, true},
		{"notification similar prefix", `{"jsonrpc":"2.0","method":"notificationsExtra/cancelled"}`, true},
		{"method leading whitespace", `{"jsonrpc":"2.0","method":" notifications/cancelled"}`, true},
		{"method trailing whitespace", `{"jsonrpc":"2.0","method":"notifications/cancelled "}`, true},
		{"method empty", `{"jsonrpc":"2.0","method":""}`, true},
		{"method null", `{"jsonrpc":"2.0","method":null}`, true},
		{"method numeric", `{"jsonrpc":"2.0","method":7}`, true},
		{"request null id", `{"jsonrpc":"2.0","id":null,"method":"tools/call"}`, true},
		{"notification null id", `{"jsonrpc":"2.0","id":null,"method":"notifications/cancelled"}`, true},
		{"response null id", `{"jsonrpc":"2.0","id":null,"result":{}}`, true},
		{"response boolean id", `{"jsonrpc":"2.0","id":true,"result":{}}`, true},
		{"response array id", `{"jsonrpc":"2.0","id":[],"result":{}}`, true},
		{"response object id", `{"jsonrpc":"2.0","id":{},"result":{}}`, true},
		{"response missing id", `{"jsonrpc":"2.0","result":{}}`, true},
		{"response both result and error", `{"jsonrpc":"2.0","id":7,"result":{},"error":null}`, true},
		{"notification with result", `{"jsonrpc":"2.0","method":"notifications/cancelled","result":{}}`, true},
		{"notification with error", `{"jsonrpc":"2.0","method":"notifications/cancelled","error":{"code":-32602}}`, true},
		{"missing version", `{"method":"notifications/cancelled"}`, true},
		{"wrong version", `{"jsonrpc":"1.0","method":"notifications/cancelled"}`, true},
		{"wrong version type", `{"jsonrpc":2,"method":"notifications/cancelled"}`, true},
		{"duplicate version", `{"jsonrpc":"2.0","jsonrpc":"2.0","method":"notifications/cancelled"}`, true},
		{"duplicate method", `{"jsonrpc":"2.0","method":"notifications/progress","method":"notifications/cancelled"}`, true},
		{"duplicate id", `{"jsonrpc":"2.0","id":1,"id":2,"result":{}}`, true},
		{"duplicate params", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{},"params":{}}`, true},
		{"duplicate result", `{"jsonrpc":"2.0","id":7,"result":0,"result":1}`, true},
		{"duplicate error", `{"jsonrpc":"2.0","id":7,"error":{"code":-32600},"error":{"code":-32602}}`, true},
		{"version key wrong case", `{"JSONRPC":"2.0","method":"notifications/cancelled"}`, true},
		{"method key wrong case", `{"jsonrpc":"2.0","Method":"notifications/cancelled"}`, true},
		{"id key wrong case", `{"jsonrpc":"2.0","ID":7,"result":{}}`, true},
		{"params key wrong case", `{"jsonrpc":"2.0","method":"notifications/cancelled","Params":{}}`, true},
		{"result key wrong case", `{"jsonrpc":"2.0","id":7,"Result":{}}`, true},
		{"error key wrong case", `{"jsonrpc":"2.0","id":7,"Error":{"code":-32602}}`, true},
		{"malformed JSON", `{"jsonrpc":"2.0","method":"notifications/cancelled"`, true},
		{"trailing request", `{"jsonrpc":"2.0","id":7,"result":{}} {"jsonrpc":"2.0","method":"tools/call"}`, true},
		{"invalid UTF-8", "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"\xff\"}", true},
		{"byte order mark", "\xef\xbb\xbf" + `{"jsonrpc":"2.0","id":7,"result":{}}`, true},
		{"empty object", `{}`, true},
		{"scalar null", `null`, true},
		{"scalar string", `"notification"`, true},
		{"empty batch", `[]`, true},
		{"nested batch", `[[{"jsonrpc":"2.0","method":"notifications/cancelled"}]]`, true},
		{"batch scalar element", `[{"jsonrpc":"2.0","id":7,"result":{}},null]`, true},
		{"malformed batch", `[{"jsonrpc":"2.0","method":"notifications/cancelled"}`, true},
		{"batch notifications", `[{"jsonrpc":"2.0","method":"notifications/progress"},{"jsonrpc":"2.0","method":"notifications/cancelled"}]`, false},
		{"batch responses", `[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"invalid params"}}]`, false},
		{"batch mixed control messages", `[{"jsonrpc":"2.0","id":7,"result":{}},{"jsonrpc":"2.0","method":"notifications/cancelled"}]`, false},
		{"batch request first", `[{"jsonrpc":"2.0","id":7,"method":"tools/call"},{"jsonrpc":"2.0","id":8,"result":{}}]`, true},
		{"batch request middle", `[{"jsonrpc":"2.0","id":7,"result":{}},{"jsonrpc":"2.0","id":8,"method":"tools/call"},{"jsonrpc":"2.0","method":"notifications/cancelled"}]`, true},
		{"batch request last", `[{"jsonrpc":"2.0","method":"notifications/cancelled"},{"jsonrpc":"2.0","id":7,"method":"tools/call"}]`, true},
		{"batch idless call first", `[{"jsonrpc":"2.0","method":"tools/call"},{"jsonrpc":"2.0","id":7,"result":{}}]`, true},
		{"batch idless call last", `[{"jsonrpc":"2.0","id":7,"result":{}},{"jsonrpc":"2.0","method":"tools/call"}]`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			before := bytes.Clone(body)
			if got := mcp.RequiresInFlightSlot(body); got != tc.want {
				t.Errorf("RequiresInFlightSlot() = %v, want %v", got, tc.want)
			}
			if !bytes.Equal(body, before) {
				t.Error("classification modified the original body")
			}
		})
	}
	t.Run("nil body", func(t *testing.T) {
		if mcp.RequiresInFlightSlot(nil) {
			t.Error("nil body must be exempt")
		}
	})
}
