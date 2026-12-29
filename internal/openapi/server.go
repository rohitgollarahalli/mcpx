package openapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/rohitgollarahalli/mcpx/internal/redact"
)

// Options configures a Server.
type Options struct {
	// Name identifies the backend (the gateway's server name); it appears in
	// the MCP serverInfo.
	Name string
	// BaseURL is the API root every operation path is appended to, e.g.
	// https://api.example.com/v1. Required.
	BaseURL string
	// Headers are set on every upstream API request (credentials). They
	// replace any same-named header parameter a tool call supplies.
	Headers map[string]string
	// Filter selects which operations are exposed as tools.
	Filter Filter
	// Timeout bounds each upstream request (default 30s).
	Timeout time.Duration
	// MaxResponseBytes caps how much of an upstream response is returned to
	// the client (default 1 MiB); longer bodies are truncated with a note.
	MaxResponseBytes int64
	// Transport is the HTTP transport for upstream requests (TLS settings);
	// nil uses http.DefaultTransport.
	Transport http.RoundTripper
	// Version is reported in serverInfo.
	Version string
}

// Server is an MCP server (Streamable HTTP, JSON responses) backed by a REST
// API. It is safe for concurrent use.
type Server struct {
	name     string
	version  string
	base     *url.URL
	headers  map[string]string
	client   *http.Client
	maxBytes int64
	tools    []*Tool
	byName   map[string]*Tool
	toolList json.RawMessage // pre-rendered tools/list result
}

const (
	defaultTimeout          = 30 * time.Second
	defaultMaxResponseBytes = 1 << 20
	// latestProtocol is answered when a client asks for a version this
	// server does not know.
	latestProtocol = "2025-06-18"
)

var supportedProtocols = map[string]bool{
	"2024-11-05": true, "2025-03-26": true, "2025-06-18": true,
}

// New builds a Server for the operations in spec selected by opts.Filter.
func New(spec *Spec, opts Options) (*Server, error) {
	if spec == nil {
		return nil, errors.New("openapi: nil spec")
	}
	base, err := url.Parse(opts.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("openapi: base url is not a valid URL: %s", redact.ParseError(err))
	}
	if base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("openapi: base url %q must be an absolute http(s) URL", redact.ConfigURL(opts.BaseURL))
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("openapi: base url %q must use http or https", redact.ConfigURL(opts.BaseURL))
	}
	base.Path = strings.TrimRight(base.Path, "/")
	base.RawQuery, base.Fragment = "", ""

	tools, err := spec.BuildTools(opts.Filter)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxBytes := opts.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}
	transport := opts.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	s := &Server{
		name:     opts.Name,
		version:  opts.Version,
		base:     base,
		headers:  opts.Headers,
		maxBytes: maxBytes,
		tools:    tools,
		byName:   make(map[string]*Tool, len(tools)),
	}
	s.client = &http.Client{
		Timeout:   timeout,
		Transport: transport,
		// Injected credentials must never follow a redirect to another
		// host (the stdlib strips Authorization cross-host, but not custom
		// API-key headers). Same-host redirects are followed as usual.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if req.URL.Host != s.base.Host || req.URL.Scheme != s.base.Scheme {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	list := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		s.byName[t.Name] = t
		list = append(list, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": t.InputSchema,
			"annotations": t.Annotations,
		})
	}
	s.toolList, err = json.Marshal(map[string]any{"tools": list})
	if err != nil {
		return nil, fmt.Errorf("openapi: rendering tool list: %w", err)
	}
	return s, nil
}

// Tools returns the generated tools in tools/list order.
func (s *Server) Tools() []*Tool { return s.tools }

// --- JSON-RPC over HTTP --------------------------------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// errUpstream marks failures of the API itself (unreachable, timeout, 5xx).
// They are answered with HTTP 502 so the gateway's circuit breaker counts
// them; client mistakes (4xx) come back as tool results with isError set,
// which lets the model correct its arguments and retry.
type errUpstream struct{ msg string }

func (e *errUpstream) Error() string { return e.msg }

// ServeHTTP implements the MCP Streamable HTTP transport for a server that
// always answers with a single JSON response (no SSE streams, no sessions).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeRPC(w, http.StatusMethodNotAllowed, nil, nil, &rpcError{Code: -32600, Message: "openapi backends accept POST only"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		writeRPC(w, http.StatusBadRequest, nil, nil, &rpcError{Code: -32700, Message: "failed to read request body"})
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		writeRPC(w, http.StatusBadRequest, nil, nil, &rpcError{Code: -32600, Message: "JSON-RPC batches are not supported"})
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil || req.Method == "" {
		writeRPC(w, http.StatusBadRequest, nil, nil, &rpcError{Code: -32700, Message: "invalid JSON-RPC request"})
		return
	}
	// Notifications (no id) and client responses expect no reply.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		writeRPC(w, http.StatusOK, req.ID, s.initialize(req.Params), nil)
	case "ping":
		writeRPC(w, http.StatusOK, req.ID, json.RawMessage(`{}`), nil)
	case "tools/list":
		writeRPC(w, http.StatusOK, req.ID, s.toolList, nil)
	case "tools/call":
		result, err := s.call(r.Context(), req.Params)
		var up *errUpstream
		switch {
		case errors.As(err, &up):
			writeRPC(w, http.StatusBadGateway, req.ID, nil, &rpcError{Code: -32000, Message: up.msg})
		case err != nil:
			w.Header().Set(NotSentHeader, "1")
			writeRPC(w, http.StatusOK, req.ID, nil, &rpcError{Code: -32602, Message: err.Error()})
		default:
			if result.notSent {
				w.Header().Set(NotSentHeader, "1")
			}
			writeRPC(w, http.StatusOK, req.ID, result, nil)
		}
	case "resources/list", "resources/templates/list", "prompts/list":
		// Not offered (capabilities say so), but answering empty keeps
		// clients that probe anyway from logging errors.
		key := map[string]string{"resources/list": "resources", "resources/templates/list": "resourceTemplates", "prompts/list": "prompts"}[req.Method]
		writeRPC(w, http.StatusOK, req.ID, map[string]any{key: []any{}}, nil)
	default:
		writeRPC(w, http.StatusOK, req.ID, nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method})
	}
}

func (s *Server) initialize(params json.RawMessage) map[string]any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	version := latestProtocol
	if supportedProtocols[p.ProtocolVersion] {
		version = p.ProtocolVersion
	}
	name := "mcpx-openapi"
	if s.name != "" {
		name += "/" + s.name
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": name, "version": s.version},
		"instructions":    "Each tool calls one REST API operation. Path, query and header parameters, and request-body fields, are tool arguments.",
	}
}

func writeRPC(w http.ResponseWriter, status int, id json.RawMessage, result any, rerr *rpcError) {
	resp := map[string]any{"jsonrpc": "2.0"}
	if len(id) > 0 {
		resp["id"] = id
	} else {
		resp["id"] = nil
	}
	if rerr != nil {
		resp["error"] = rerr
	} else {
		resp["result"] = result
	}
	b, _ := json.Marshal(resp)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	w.Write(b)
}

// --- tool execution ------------------------------------------------------------

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callResult struct {
	Content []content `json:"content"`
	IsError bool      `json:"isError,omitempty"`
	// notSent is set when the call was refused before the API was contacted
	// (a bad argument, a request the client would not send). The reply says so
	// to the gateway (NotSentHeader) so it neither counts it as the API
	// answering nor as a failure.
	notSent bool
}

// NotSentHeader is set on the in-process reply to a tools/call that never
// reached the API. The gateway removes it before the reply goes to a client.
const NotSentHeader = "X-Mcpx-Not-Sent"

func (s *Server) call(ctx context.Context, raw json.RawMessage) (*callResult, error) {
	var p callParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("invalid tools/call params: %v", err)
	}
	t, ok := s.byName[p.Name]
	if !ok {
		return nil, fmt.Errorf("unknown tool %q", p.Name)
	}
	req, err := s.buildRequest(ctx, t, p.Arguments)
	if err != nil {
		// Argument problems are the model's to fix: report as a tool error.
		return &callResult{Content: []content{{Type: "text", Text: err.Error()}}, IsError: true, notSent: true}, nil
	}
	var attempted atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GetConn:      func(string) { attempted.Store(true) },
		DNSStart:     func(httptrace.DNSStartInfo) { attempted.Store(true) },
		ConnectStart: func(string, string) { attempted.Store(true) },
	}))
	resp, err := s.client.Do(req)
	if err != nil {
		if !attempted.Load() {
			// Refused before any connection was tried (a request the HTTP
			// client would not send): the model's to fix, not an API outage,
			// so it must not count toward the circuit breaker.
			return &callResult{Content: []content{{Type: "text", Text: "request not sent: " + scrubURLError(err)}}, IsError: true, notSent: true}, nil
		}
		return nil, &errUpstream{msg: "upstream API request failed: " + scrubURLError(err)}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, s.maxBytes+1))
	if err != nil {
		return nil, &errUpstream{msg: "reading upstream API response: " + err.Error()}
	}
	truncated := int64(len(data)) > s.maxBytes
	if truncated {
		data = data[:s.maxBytes]
	}
	if resp.StatusCode >= 500 {
		return nil, &errUpstream{msg: fmt.Sprintf("upstream API returned HTTP %d: %s", resp.StatusCode, snippet(data))}
	}
	text := string(data)
	if text == "" {
		text = fmt.Sprintf("HTTP %d %s (empty body)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	if resp.StatusCode >= 300 {
		text = fmt.Sprintf("HTTP %d %s\n\n%s", resp.StatusCode, http.StatusText(resp.StatusCode), text)
	}
	if truncated {
		text += fmt.Sprintf("\n\n[mcpx: response truncated to %d bytes]", s.maxBytes)
	}
	return &callResult{Content: []content{{Type: "text", Text: text}}, IsError: resp.StatusCode >= 300}, nil
}

// scrubURLError drops the request URL from client errors: query parameters
// can carry user data that does not belong in error messages and logs.
func scrubURLError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 512 {
		s = s[:512] + "..."
	}
	return s
}

// buildRequest maps tool arguments onto the operation's path, query, header
// and body. Unknown arguments are rejected rather than silently dropped, so
// a model that misnames a field finds out.
func (s *Server) buildRequest(ctx context.Context, t *Tool, args map[string]any) (*http.Request, error) {
	op := t.op
	known := map[string]bool{}
	path := op.path
	query := url.Values{}
	headers := http.Header{}

	for i, p := range op.params {
		arg := t.argNames[i]
		known[arg] = true
		v, present := args[arg]
		if !present || v == nil {
			if p.required {
				return nil, fmt.Errorf("missing required argument %q", arg)
			}
			continue
		}
		switch p.in {
		case "path":
			sv, err := scalarString(v)
			if err != nil {
				return nil, fmt.Errorf("argument %q: %v", arg, err)
			}
			// A path parameter value is escaped (a slash becomes %2F) and may not
			// hold a dot part: a hop that decodes %2F and then normalises the
			// path would let "../x" walk to another endpoint.
			if sv == "" || badPathValue(sv) || hasDotPart(sv) {
				return nil, fmt.Errorf("argument %q: invalid path segment %q", arg, sv)
			}
			path = strings.ReplaceAll(path, "{"+p.name+"}", url.PathEscape(sv))
		case "query":
			if err := addQuery(query, p, arg, v); err != nil {
				return nil, err
			}
		case "header":
			sv, err := scalarString(v)
			if err != nil {
				return nil, fmt.Errorf("argument %q: %v", arg, err)
			}
			if !validHeaderValue(sv) {
				return nil, fmt.Errorf("argument %q: header values must not contain control characters other than tab", arg)
			}
			headers.Set(p.name, sv)
		}
	}

	var body io.Reader
	switch t.bodyMode {
	case "arg":
		known["body"] = true
		if v, ok := args["body"]; ok && v != nil {
			b, err := json.Marshal(v)
			if err != nil {
				return nil, fmt.Errorf("argument \"body\": %v", err)
			}
			body = bytes.NewReader(b)
		} else if op.body.required {
			return nil, fmt.Errorf("missing required argument \"body\"")
		}
	case "flat":
		obj := map[string]any{}
		for name := range t.bodyProps {
			known[name] = true
			if v, ok := args[name]; ok {
				obj[name] = v
			}
		}
		if len(obj) > 0 || op.body.required {
			b, err := json.Marshal(obj)
			if err != nil {
				return nil, fmt.Errorf("request body: %v", err)
			}
			body = bytes.NewReader(b)
		}
	}

	var unknown []string
	for k := range args {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown argument(s): %s", strings.Join(unknown, ", "))
	}

	// Keep the encoded form exactly as built: decoding and re-encoding
	// would turn an escaped slash inside an id back into a path separator.
	escaped := s.base.EscapedPath() + escapeTemplate(path)
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		return nil, fmt.Errorf("building request path: %v", err)
	}
	if hasDotPart(decoded) {
		return nil, fmt.Errorf("building request path: the path has a dot segment")
	}
	u := *s.base
	u.Path, u.RawPath = decoded, escaped
	// url.Values.Encode writes a space as '+' (a literal '+' becomes %2B).
	// Use %20 instead, as the OpenAPI style examples do: strict servers do
	// not read '+' as a space, and every server decodes %20.
	u.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20")

	req, err := http.NewRequestWithContext(ctx, op.method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("building request: %v", err)
	}
	for k, vs := range headers {
		req.Header[k] = vs
	}
	if body != nil {
		req.Header.Set("Content-Type", op.body.contentType)
	}
	req.Header.Set("Accept", "application/json, */*;q=0.5")
	req.Header.Set("User-Agent", "mcpx-openapi")
	// Injected credentials go last so a tool argument can never replace them.
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

// escapeTemplate returns path with its literal parts escaped but already
// percent-encoded parameter values left alone. Values were inserted with
// url.PathEscape, so the only '%' characters present start escape sequences
// that must survive verbatim (a slash inside an id stays %2F).
func escapeTemplate(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '%' && i+2 < len(p) {
			b.WriteString(p[i : i+3])
			i += 2
			continue
		}
		if c == '/' {
			b.WriteByte('/')
			continue
		}
		b.WriteString(url.PathEscape(string(c)))
	}
	return b.String()
}

func addQuery(q url.Values, p param, arg string, v any) error {
	switch x := v.(type) {
	case []any:
		vals := make([]string, 0, len(x))
		for _, item := range x {
			sv, err := scalarString(item)
			if err != nil {
				return fmt.Errorf("argument %q: %v", arg, err)
			}
			vals = append(vals, sv)
		}
		switch {
		case p.explode:
			for _, sv := range vals {
				q.Add(p.name, sv)
			}
		case len(vals) > 0:
			q.Set(p.name, strings.Join(vals, p.sep))
		default:
			// An empty array is omitted, as the exploded form sends no
			// value either, rather than sent as "name=".
		}
	case map[string]any:
		// Deep-object styles vary between APIs; send the object as JSON,
		// which is unambiguous and widely accepted.
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Errorf("argument %q: %v", arg, err)
		}
		q.Set(p.name, string(b))
	default:
		sv, err := scalarString(v)
		if err != nil {
			return fmt.Errorf("argument %q: %v", arg, err)
		}
		q.Set(p.name, sv)
	}
	return nil
}

// scalarString renders a JSON scalar the way it appears in a URL: numbers in
// their shortest form, booleans as true/false.
func scalarString(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case bool:
		return strconv.FormatBool(x), nil
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), nil
	case json.Number:
		return x.String(), nil
	case int:
		return strconv.Itoa(x), nil
	case int64:
		return strconv.FormatInt(x, 10), nil
	default:
		return "", fmt.Errorf("expected a string, number or boolean, got %T", v)
	}
}

// Probe reports whether the upstream API is reachable: any HTTP response to
// a GET on the base URL counts, except a 5xx. Used by the gateway's /health.
func (s *Server) Probe(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base.String(), nil)
	if err != nil {
		return err
	}
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return errors.New("unreachable: " + scrubURLError(err))
	}
	// Drain a little so the connection can be reused; a read error here
	// says nothing about the API's health.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("server error: %d", resp.StatusCode)
	}
	return nil
}

// hasDotPart reports whether v, split on '/' and '\\', has a part that a
// backend may read as a dot segment, as written or after one round of
// percent-decoding: "." and ".." and, since some backends trim, any part made
// only of dots and spaces (with a dot) once a ";parameter" tail is cut.
func hasDotPart(v string) bool {
	for _, form := range []string{v, unescapeOrSelf(v)} {
		for _, part := range strings.FieldsFunc(form, func(r rune) bool { return r == '/' || r == '\\' }) {
			if i := strings.IndexByte(part, ';'); i >= 0 {
				part = part[:i]
			}
			if strings.Contains(part, ".") && strings.Trim(part, ". ") == "" {
				return true
			}
		}
	}
	return false
}

// badPathValue reports a path value with a control character (a NUL, say, that
// a backend written in C would read as the end), or a character whose
// compatibility form is a dot or a slash (a fullwidth "．．" is ".." to a
// backend that normalises the path; the main proxy refuses the same).
func badPathValue(v string) bool {
	for _, r := range v {
		switch {
		case r < 0x20 || r == 0x7f:
			return true
		case r >= 0x80 && strings.ContainsAny(norm.NFKC.String(string(r)), "./\\"):
			return true
		}
	}
	return false
}

func unescapeOrSelf(v string) string {
	if u, err := url.PathUnescape(v); err == nil {
		return u
	}
	return v
}

// validHeaderValue is false for any byte below 0x20 other than tab, and for DEL.
func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}
