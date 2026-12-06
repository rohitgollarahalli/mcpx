# Reason Codes Reference

This page documents every reason code returned when `mcpx` denies or rejects a request, generated from [`internal/policy/codes.go`](../internal/policy/codes.go), [`testdata/conformance/`](../testdata/conformance/README.md), [`internal/proxy/proxy.go`](../internal/proxy/proxy.go), and [`internal/proxy/requestlimit.go`](../internal/proxy/requestlimit.go).

## Policy Denials (`deny` — HTTP `403`, JSON-RPC `-32600`)

Policy denials happen in `policy.Engine.Evaluate` after the gateway reads a valid MCP request (`internal/proxy/proxy.go`).

| Code | HTTP Status | JSON-RPC Code | When it Fires | Example Request |
| --- | --- | --- | --- | --- |
| `read_only` | 403 | -32600 | Policy has `read_only: true` and the request is `tools/call` (`tools/list` is allowed) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ls","arguments":{}}}` |
| `tool_denied` | 403 | -32600 | Tool is listed in `deny_tools` | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":{}}}` |
| `tool_not_allowed` | 403 | -32600 | `allow_tools` is configured and omits the tool | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cat","arguments":{}}}` |
| `params_unparseable` | 403 | -32600 | `tools/call` params could not be parsed by `policy.Engine.Evaluate` directly (gateway screens invalid params earlier as `invalid_tool_call`) | Direct `Evaluate` call with non-object `tools/call` params |
| `arg_key_ambiguous` | 403 | -32600 | For a tool with rules, an argument name collides with a rule key or another argument after case folding | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"Mode":"ro"}}}` |
| `arg_required` | 403 | -32600 | Required argument defined in `tool_rules` is missing | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}}}` |
| `arg_non_scalar` | 403 | -32600 | Argument targeted by a rule is an object, array, or `null` | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"mode":{"nested":"object"}}}}` |
| `arg_rule_violated` | 403 | -32600 | Argument value fails `equals`, `one_of`, `prefix`, `suffix`, or `regex` (`tool_rules.t.args.mode.equals: "ro"`) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"mode":"rw"}}}` |
| `arg_number_unsupported` | 403 | -32600 | Number targeted by a rule has an exponent outside `-400..400` or more than 4 exponent digits after leading zeros | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"n":1e500}}}` |

## Gateway Rejections (`reject` — HTTP `400`)

Gateway rejections happen in fail-closed request screening before policy runs (`testdata/conformance/`).

| Code | HTTP Status | JSON-RPC Code | When it Fires | Example Request |
| --- | --- | --- | --- | --- |
| `batch_unsupported` | 400 | -32600 | Request body is a JSON-RPC batch array | `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ls","arguments":{}}}]` |
| `invalid_utf8` | 400 | -32700 | Request body contains invalid UTF-8 byte sequences (represented in conformance vectors with `body_hex`) | `body_hex: 7b...226c73ff227d7d` (raw `0xff` byte inside `"ls\xff"`) |
| `byte_order_mark` | 400 | -32700 | Request body begins with raw UTF-8 BOM bytes `EF BB BF` (represented in conformance vectors with `body_hex`) | `body_hex: efbbbf7b...` (`EF BB BF` prefix before `{`) |
| `invalid_json` | 400 | -32700 | Request body is not a single valid JSON value (syntax error, trailing data, or non-JSON whitespace) | `not json` |
| `invalid_message` | 400 | -32600 | Valid JSON that is not a readable JSON-RPC message (non-object, wrong-typed `jsonrpc`/`method`/`id`, or missing `method` under inspection) | `"hello"` |
| `ambiguous_keys` | 400 | -32600 | Duplicate or case-variant top-level JSON keys (or any nested key when `inspection: true`) | `{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"rm"}}` |
| `invalid_id` | 400 | -32600 | `id` is `null`, not a string/number, or a number exceeding float64/precision bounds | `{"jsonrpc":"2.0","id":null,"method":"tools/list"}` |
| `ambiguous_params` | 400 | -32602 | `tools/call` params have duplicate or case-variant `name`/`arguments` keys, or duplicate keys at any depth | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ls","Name":"rm"}}` |
| `invalid_tool_call` | 400 | -32602 | `tools/call` params are missing, wrong-typed, or have an empty/missing `name` | `{"jsonrpc":"2.0","id":1,"method":"tools/call"}` |

## Request Size Limit (HTTP `413`)

| Code | HTTP Status | JSON-RPC Code | When it Fires | Example Request |
| --- | --- | --- | --- | --- |
| `request_too_large` | 413 | -32600 | Request body exceeds `limits.max_request_bytes` (`internal/proxy/requestlimit.go:86`, `id: null`) | Body larger than `limits.max_request_bytes` (covered by `requestlimit_test.go`) |

## Notes

- All 19 reason codes carry a JSON-RPC error code: `-32600` for policy denials (`403`), `request_too_large` (`413`), and envelope rejections (`400`); `-32700` for UTF-8/BOM/JSON parse rejections (`400`); and `-32602` for `ambiguous_params` and `invalid_tool_call` (`400`).
- Only `params_unparseable` and `request_too_large` have no conformance vector in `testdata/conformance/` (they are covered by policy unit tests and `internal/proxy/requestlimit_test.go`).
