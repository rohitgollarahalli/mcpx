# Reason Codes Reference

This page documents every reason code defined in [`internal/policy/codes.go`](../internal/policy/codes.go), derived from [`testdata/conformance/`](../testdata/conformance/README.md), [`internal/proxy/proxy.go`](../internal/proxy/proxy.go), [`internal/proxy/dlp.go`](../internal/proxy/dlp.go), and [`internal/proxy/requestlimit.go`](../internal/proxy/requestlimit.go).

## Policy Denials (`deny` — HTTP `403`, JSON-RPC `-32600`)

Policy denials happen in `policy.Engine.Evaluate` after the gateway reads a valid MCP request (`internal/proxy/proxy.go`).

| Code | HTTP Status | JSON-RPC Code | When it Fires (and matching rule) | Example Request |
| --- | --- | --- | --- | --- |
| `read_only` | 403 | -32600 | Policy has `read_only: true` and the request is `tools/call` (`tools/list` is allowed) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ls","arguments":{}}}` |
| `tool_denied` | 403 | -32600 | Tool is listed in `deny_tools` (`deny_tools: ["rm"]`) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":{}}}` |
| `tool_not_allowed` | 403 | -32600 | `allow_tools` is set and omits the tool (`allow_tools: ["ls"]`) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cat","arguments":{}}}` |
| `params_unparseable` | 403 | -32600 | `tools/call` params cannot be read as a tool call in `policy.Engine.Evaluate` directly (gateway screens malformed params earlier as `invalid_tool_call`) | Direct `Evaluate` call with non-object `tools/call` params |
| `arg_key_ambiguous` | 403 | -32600 | For a tool with rules (`tool_rules.t.args.mode.equals: "ro"`), an argument name differs from a rule key or another argument only in case | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"Mode":"ro"}}}` |
| `arg_required` | 403 | -32600 | Required argument is missing (`tool_rules.t.args.sql.required: true`) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}}}` |
| `arg_non_scalar` | 403 | -32600 | Argument targeted by a rule is an object, array, or `null` (`tool_rules.t.args.mode.equals: "ro"`) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"mode":{"nested":"object"}}}}` |
| `arg_rule_violated` | 403 | -32600 | Argument fails `equals`, `one_of`, `prefix`, `suffix`, or `regex` (`tool_rules.t.args.mode.equals: "ro"`) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"mode":"rw"}}}` |
| `arg_number_unsupported` | 403 | -32600 | Number targeted by a rule (`tool_rules.t.args.n.equals: "1"`) has a decimal exponent outside `-400..400` or more than 4 exponent digits after leading zeros | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"n":1e500}}}` |

## Tool Integrity & DLP Inspection Denials

Inspection checks run in the gateway when `inspection.tool_integrity` or `inspection.dlp` is active (`internal/proxy/proxy.go`, `internal/proxy/dlp.go`).

| Code | HTTP Status | JSON-RPC Code | When it Fires | Example Trigger |
| --- | --- | --- | --- | --- |
| `tool_schema_changed` | 403 | -32600 | `inspection.tool_integrity: enforce` and the tool's latest `tools/list` schema differs from its pinned schema | Calling a tool after its advertised schema changed |
| `tool_not_pinned` | 403 | -32600 | `inspection.tool_integrity: enforce` and the tool name has not been seen in a `tools/list` reply from the server (or params/name cannot be safely matched) | Calling an unpinned tool before `tools/list` |
| `dlp_argument` | 403 | -32600 | `inspection.dlp.arguments: block` and a `tools/call` argument matches a DLP rule (matched text is never included in the reply) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"token":"ghp_..."}}}` |
| `dlp_result` | 502 | -32000 | `inspection.dlp.results: block` and a 2xx backend tool result matches a DLP rule (or SSE stream terminates with JSON-RPC `-32000` error event) | Backend response body matching a DLP rule |
| `dlp_uninspectable` | 403 / 502 | -32600 / -32000 | `403` (`-32600`) when `inspection.dlp.arguments: block` cannot parse request params as JSON; `502` (`-32000`) when `inspection.dlp.results` (`block` or `redact`) receives non-JSON or unexpected `Content-Encoding` | Non-JSON or unexpected `Content-Encoding` response under `inspection.dlp.results: block` |

## Gateway Rejections (`reject` — HTTP `400`)

Gateway rejections happen in fail-closed request screening (`internal/proxy/proxy.go`) **only when screening is on** (a policy, DLP rule, or `inspection` is enabled for the server/client). A server with no policy, DLP, or inspection forwards `not json` and batch requests directly to the backend.

| Code | HTTP Status | JSON-RPC Code | When it Fires | Example Request |
| --- | --- | --- | --- | --- |
| `batch_unsupported` | 400 | -32600 | Request body is a JSON array (JSON-RPC batch) | `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ls","arguments":{}}}]` |
| `invalid_utf8` | 400 | -32700 | Request body contains invalid UTF-8 byte sequences (conformance vectors use `body_hex`) | `body_hex: 7b...226c73ff227d7d` (raw `0xff` byte inside `"ls\xff"`) |
| `byte_order_mark` | 400 | -32700 | Request body starts with UTF-8 BOM bytes `EF BB BF` (reported as `byte_order_mark` with `inspection` on; otherwise `invalid_json`) | `body_hex: efbbbf7b...` (`EF BB BF` prefix before `{`) |
| `invalid_json` | 400 | -32700 | Request body is not a single valid JSON value (syntax error, trailing data, or non-JSON whitespace) | `not json` |
| `invalid_message` | 400 | -32600 | Valid JSON that is not a readable JSON-RPC message (non-object, wrong-typed `jsonrpc`/`method`/`id`, or missing method/result/error) | `"hello"` |
| `ambiguous_keys` | 400 | -32600 | Duplicate or case-variant top-level `jsonrpc`, `id`, `method`, or `params` keys (unrelated top-level keys like `{"x":1,"x":2}` pass with policy only and are rejected only when `inspection` is on) | `{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"rm"}}` |
| `invalid_id` | 400 | -32600 | Request `id` is `null`, not a string or number, or exceeds float64 exact precision | `{"jsonrpc":"2.0","id":null,"method":"tools/list"}` |
| `ambiguous_params` | 400 | -32602 | `tools/call` params have duplicate or case-variant `name`/`arguments` keys, or duplicate keys at any depth inside `params` | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ls","Name":"rm"}}` |
| `invalid_tool_call` | 400 | -32602 | `tools/call` params are missing, wrong-typed, or have an empty/missing `name` | `{"jsonrpc":"2.0","id":1,"method":"tools/call"}` |

## Request Size Limit (HTTP `413`)

Runs unconditionally before body parsing, with or without policy or inspection enabled.

| Code | HTTP Status | JSON-RPC Code | When it Fires | Example Trigger |
| --- | --- | --- | --- | --- |
| `request_too_large` | 413 | -32600 | Request body exceeds `limits.max_request_bytes` (`id: null`) | Body larger than `limits.max_request_bytes` |

## Important Notes

- **Code strings in replies:** For policy engine denials (`read_only`, `tool_denied`, `tool_not_allowed`, `params_unparseable`, `arg_*`) and `400` gateway rejections, **the machine code string is not included in the HTTP/JSON-RPC reply**. For example, a denied tool returns `tool "rm" is denied on server "up"` — do not alert on `tool_denied` appearing in client responses. By contrast, inspection/DLP denials (`tool_schema_changed`, `tool_not_pinned`, `dlp_argument`, `dlp_result`, `dlp_uninspectable`) and `request_too_large` prefix the reason code into the reply message.
- **Conformance coverage:** All 17 screening and policy-rule codes are exercised in [`testdata/conformance/`](../testdata/conformance/README.md). `params_unparseable` (screened earlier as `invalid_tool_call`), `request_too_large`, and the 5 gateway integrity/DLP codes (`tool_schema_changed`, `tool_not_pinned`, `dlp_argument`, `dlp_result`, `dlp_uninspectable`) are covered by Go package tests instead of conformance vectors.
