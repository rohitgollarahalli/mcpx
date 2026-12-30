package mcp

import (
	"bytes"
	"encoding/json"
	"testing"
)

// The gateway parses bytes from clients and backends it does not trust, so
// the parsers must never panic and must keep their basic promises for any
// input. Run longer locally with, for example:
//
//	go test ./internal/mcp -run '^$' -fuzz FuzzParseRequest -fuzztime 2m

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":1}}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	f.Add([]byte(`[{"jsonrpc":"2.0","id":"a","method":"ping"}]`))
	f.Add([]byte(`{"id":12345678901234567890,"method":"tools/list"}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"example"}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"result":{"method":"tools/call","id":2}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid params"}}`))
	f.Add([]byte(`[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","method":"tools/call"}]`))
	f.Add([]byte(`{"jsonrpc":"2.0","method":"Notifications/cancelled"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","method":"notifications/progress","method":"notifications/cancelled"}`))
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"\xff\"}"))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkInFlightClassification(t, data)
		req, err := ParseRequest(data)
		if err != nil && req != nil {
			t.Fatalf("ParseRequest returned both a request and an error for %q", data)
		}
		if req != nil {
			if req.Method == "" {
				t.Fatalf("ParseRequest returned a request with no method for %q", data)
			}
			// A parsed request must survive a marshal and parse round trip
			// with the same method.
			out, merr := json.Marshal(req)
			if merr != nil {
				return // e.g. a value json cannot re-encode; not a parser bug
			}
			again, perr := ParseRequest(out)
			if perr != nil || again == nil || again.Method != req.Method {
				t.Fatalf("round trip changed the request: %q -> %q (%v)", data, out, perr)
			}
			// Must not panic whatever the params look like.
			_, _ = ParseToolCall(req)
		}
		_ = RawID(data)
	})
}

// Exercise classification before ParseRequest's early returns so malformed
// inputs, responses and batches receive fuzz coverage too. The generated
// envelopes have fixed semantics; arbitrary input is payload, never an oracle.
func checkInFlightClassification(t *testing.T, data []byte) {
	t.Helper()
	before := bytes.Clone(data)
	want := RequiresInFlightSlot(data)
	if !bytes.Equal(data, before) {
		t.Fatal("classification modified the input body")
	}
	padded := append([]byte(" \t"), data...)
	padded = append(padded, '\r', '\n')
	if RequiresInFlightSlot(padded) != want {
		t.Fatal("JSON whitespace changed classification")
	}

	params := map[string]any{"name": "example", "arguments": map[string]any{"data": string(data)}}
	call := map[string]any{"jsonrpc": "2.0", "method": "tools/call", "params": params}
	request := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
	// Include a request-looking object in control payloads to catch a
	// classifier that searches recursively instead of judging the envelope.
	payload := map[string]any{"data": string(data), "request": call}
	notification := map[string]any{"jsonrpc": "2.0", "method": "notifications/custom", "params": payload}
	response := map[string]any{"jsonrpc": "2.0", "id": 1, "result": payload}
	errorResponse := map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": -32602, "message": "invalid params", "data": payload}}
	for _, tc := range []struct {
		name    string
		message any
		want    bool
	}{
		{"request", request, true},
		{"idless call", call, true},
		{"notification", notification, false},
		{"result response", response, false},
		{"error response", errorResponse, false},
		{"batch with idless call", []any{response, notification, call}, true},
		{"control-only batch", []any{response, notification, errorResponse}, false},
	} {
		body, err := json.Marshal(tc.message)
		if err != nil {
			t.Fatal(err)
		}
		if got := RequiresInFlightSlot(body); got != tc.want {
			t.Fatalf("%s: RequiresInFlightSlot() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func FuzzParseToolsListResult(f *testing.F) {
	f.Add([]byte(`{"tools":[{"name":"a","description":"d","inputSchema":{"type":"object"}}]}`))
	f.Add([]byte(`{"tools":null,"nextCursor":"c"}`))
	f.Add([]byte(`{"tools":[1,"x",null]}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := ParseToolsListResult(json.RawMessage(data))
		if err != nil {
			return
		}
		for _, raw := range res.Tools {
			_ = ToolName(raw)
		}
	})
}
