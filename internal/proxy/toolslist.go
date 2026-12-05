package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// maxToolsListBytes caps how much of a tools/list reply is buffered for
// inspection; larger replies are blocked.
const maxToolsListBytes = 16 << 20

// inspectToolsListResponse is the ModifyResponse step for a tools/list reply
// while inspection is on. The reply is forwarded only if the gateway can read
// it as exactly one JSON-RPC response, and what the client receives is always
// re-encoded from what the gateway parsed and filtered, never the backend's
// original bytes. Anything else is blocked (fail closed).
//
// We ask the backend for identity-encoded JSON, but a backend may answer with
// SSE (which Streamable HTTP allows), with a Content-Encoding, or with an
// error status. SSE is read and the response matching the request id is
// extracted; everything else that cannot be read is blocked.
func (g *Gateway) inspectToolsListResponse(resp *http.Response, info *reqInfo) error {
	if resp.StatusCode != http.StatusOK {
		return g.blockToolsList(resp, info, fmt.Sprintf("backend answered tools/list with status %d", resp.StatusCode))
	}
	if enc := unsupportedEncoding(resp.Header); enc != "" {
		return g.blockToolsList(resp, info, "backend answered tools/list with Content-Encoding "+enc)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxToolsListBytes+1))
	resp.Body.Close()
	if err != nil {
		return g.blockToolsList(resp, info, "reading the tools/list reply failed")
	}
	if len(body) > maxToolsListBytes {
		return g.blockToolsList(resp, info, "reply larger than the inspection limit")
	}
	if isEventStream(resp.Header.Get("Content-Type")) {
		body, err = selectSSEResponse(body, info.id)
		if err != nil {
			return g.blockToolsList(resp, info, "event stream: "+err.Error())
		}
	}
	out, err := g.processToolsList(info.server, info.client, body)
	if err != nil {
		return g.blockToolsList(resp, info, err.Error())
	}
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.ContentLength = int64(len(out))
	resp.TransferEncoding = nil
	resp.Body = io.NopCloser(bytes.NewReader(out))
	return nil
}

// isEventStream reports whether a Content-Type value is text/event-stream,
// ignoring case and parameters.
func isEventStream(ct string) bool {
	mt, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(mt), "text/event-stream")
}

// unsupportedEncoding returns the first Content-Encoding token that is not
// identity, across all header values and comma-separated tokens, or "".
func unsupportedEncoding(h http.Header) string {
	for _, v := range h.Values("Content-Encoding") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok != "" && tok != "identity" {
				return tok
			}
		}
	}
	return ""
}

// bodyHeaders describe the backend's body, which a blocked reply replaces.
var bodyHeaders = []string{
	"Content-Length", "Content-Encoding", "Content-Type", "Content-Range",
	"Content-Md5", "Digest", "Etag", "Transfer-Encoding",
}

// blockToolsList replaces the body of an uninspectable tools/list reply with
// a JSON-RPC error and records the block for the audit entry handleMCP
// writes. A non-2xx reply keeps its status and headers (a 401 challenge, a
// 404 session expiry and a 429 back-off still work); a 2xx reply becomes 502.
// Backend headers other than those describing the old body are kept either
// way (Mcp-Session-Id and the like).
func (g *Gateway) blockToolsList(resp *http.Response, info *reqInfo, reason string) error {
	if resp.Body != nil {
		resp.Body.Close()
	}
	status := resp.StatusCode
	if status >= 200 && status < 300 {
		status = http.StatusBadGateway
	}
	info.blockReason = "tools/list blocked, reply cannot be inspected: " + reason
	info.blockStatus = status

	body, err := json.Marshal(mcp.NewRawErrorResponse(info.id, -32000,
		"tools/list reply could not be inspected and was blocked: "+reason))
	if err != nil {
		return err
	}
	for _, h := range bodyHeaders {
		resp.Header.Del(h)
	}
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.StatusCode = status
	resp.Status = strconv.Itoa(status) + " " + http.StatusText(status)
	resp.ContentLength = int64(len(body))
	resp.TransferEncoding = nil
	resp.Trailer = nil
	resp.Uncompressed = false
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return nil
}

// sseMessages splits an event stream into the data payloads of its events,
// following the WHATWG SSE parsing rules (CRLF, CR and LF line ends, comments,
// multi-line data). Events without data are skipped. A stream that ends inside
// a line or an event is rejected: a client may or may not act on it.
func sseMessages(body []byte) ([]string, error) {
	s := strings.ReplaceAll(string(body), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	if last := lines[len(lines)-1]; last != "" {
		return nil, errors.New("stream ends inside a line")
	}
	lines = lines[:len(lines)-1]
	var (
		out      []string
		data     []string
		hasData  bool
		evType   string
		hasEvent bool
	)
	for _, line := range lines {
		if line == "" {
			if hasData {
				if hasEvent && evType != "message" {
					return nil, fmt.Errorf("unexpected event type %q", evType)
				}
				out = append(out, strings.Join(data, "\n"))
			}
			data, hasData, evType, hasEvent = nil, false, "", false
			continue
		}
		if line[0] == ':' {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "data":
			data = append(data, value)
			hasData = true
		case "event":
			evType, hasEvent = value, true
		}
	}
	if hasData || hasEvent {
		return nil, errors.New("stream ends inside an event")
	}
	return out, nil
}

// selectSSEResponse returns the one JSON-RPC response in an event stream whose
// id is id. Notifications and server-to-client requests are dropped. It is an
// error if no response, or more than one, matches, or if any event is not a
// single JSON-RPC message.
func selectSSEResponse(body []byte, id json.RawMessage) ([]byte, error) {
	if len(bytes.TrimSpace(id)) == 0 {
		return nil, errors.New("request has no id to match a response against")
	}
	events, err := sseMessages(body)
	if err != nil {
		return nil, err
	}
	var match []byte
	n := 0
	for _, data := range events {
		data = strings.TrimSpace(data)
		if data == "" {
			continue
		}
		if data[0] != '{' {
			return nil, errors.New("event is not a single JSON-RPC message")
		}
		if err := mcp.CheckExactKeys([]byte(data), "jsonrpc", "id", "method", "result", "error"); err != nil {
			return nil, err
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte(data), &m); err != nil {
			return nil, errors.New("event is not valid JSON")
		}
		_, hasMethod := m["method"]
		_, hasResult := m["result"]
		_, hasError := m["error"]
		switch {
		case hasMethod && (hasResult || hasError):
			return nil, errors.New("event is both a request and a response")
		case hasMethod:
			continue
		case !hasResult && !hasError:
			return nil, errors.New("event is not a JSON-RPC message")
		}
		if bytes.Equal(bytes.TrimSpace(m["id"]), bytes.TrimSpace(id)) {
			match = []byte(data)
			n++
		}
	}
	if n != 1 {
		return nil, fmt.Errorf("%d responses match the request id, want 1", n)
	}
	return match, nil
}

// rpcReply is how the gateway re-encodes a tools/list reply: only the four
// JSON-RPC fields it has parsed.
type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// processToolsList checks a tools/list reply and returns the body to send to
// the client. The body must be exactly one JSON-RPC response object; a batch,
// trailing data, case-variant or duplicate keys, a missing result or a
// malformed tools array is an error and the caller must block the reply. An
// error reply from the backend passes. Otherwise it drops tools whose schema
// mutated (enforce mode) and tools the policy forbids (when filtering is
// enabled), logs integrity violations to the audit trail, and returns a body
// re-encoded from the parsed values, so that nothing the gateway did not see
// reaches the client.
func (g *Gateway) processToolsList(server, client string, body []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("reply is not a single JSON-RPC response object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var rep rpcReply
	if err := dec.Decode(&rep); err != nil {
		return nil, errors.New("reply is not valid JSON-RPC: " + err.Error())
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("reply has data after the JSON-RPC response")
	}
	if err := mcp.CheckExactKeys(trimmed, "jsonrpc", "id", "result", "error"); err != nil {
		return nil, errors.New("reply has duplicate or case-variant JSON-RPC keys")
	}
	if rep.JSONRPC == "" {
		rep.JSONRPC = "2.0"
	}
	if len(rep.Error) > 0 && string(rep.Error) != "null" {
		rep.Result = nil
		return marshalCompact(rep)
	}
	rep.Error = nil

	var result map[string]json.RawMessage
	if len(rep.Result) == 0 || json.Unmarshal(rep.Result, &result) != nil || result == nil {
		return nil, errors.New("reply has no result object")
	}
	if err := mcp.CheckExactKeys(rep.Result, "tools"); err != nil {
		return nil, errors.New("result has duplicate or case-variant tools keys")
	}
	rawTools, ok := result["tools"]
	if !ok || len(bytes.TrimSpace(rawTools)) == 0 || bytes.TrimSpace(rawTools)[0] != '[' {
		return nil, errors.New("result has no tools array")
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return nil, errors.New("result tools is not an array")
	}
	for _, raw := range tools {
		if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '{' {
			return nil, errors.New("tools entry is not an object")
		}
		if err := mcp.CheckExactKeys(raw, "name"); err != nil {
			return nil, errors.New("tool has duplicate or case-variant name keys")
		}
	}

	// Schema-integrity pinning: detect mutated tools.
	drop := make(map[string]bool)
	if g.tools != nil && g.tools.Enabled() {
		enforce := g.tools.Mode() == integrity.ModeEnforce
		for _, v := range g.tools.Check(server, tools) {
			g.audit.Log(audit.Entry{
				Timestamp: time.Now().UTC(),
				Server:    server,
				Method:    mcp.MethodToolsList,
				Tool:      v.Tool,
				Allowed:   !enforce,
				Reason:    "tool schema changed since pinned baseline (possible rug-pull/mutation)",
			})
			if enforce {
				drop[v.Tool] = true
			}
		}
	}

	kept := make([]json.RawMessage, 0, len(tools))
	for _, raw := range tools {
		name := mcp.ToolName(raw)
		if drop[name] {
			continue
		}
		if g.filter && !g.policy.ToolAllowed(server, client, name) {
			continue
		}
		kept = append(kept, raw)
	}
	newTools, err := marshalCompact(kept)
	if err != nil {
		return nil, err
	}
	result["tools"] = newTools
	if rep.Result, err = marshalCompact(result); err != nil {
		return nil, err
	}
	return marshalCompact(rep)
}
