package mcp

import (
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
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := ParseRequest(data)
		if err == nil && req != nil && req.Method == "" {
			t.Fatalf("ParseRequest returned a request with no method for %q", data)
		}
		if req != nil {
			// Must not panic whatever the params look like.
			_, _ = ParseToolCall(req)
		}
		_ = RawID(data)
	})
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
