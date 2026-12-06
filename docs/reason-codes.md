# Reason Codes Reference

This page documents all reason codes used by mcpx when denying or rejecting requests. Each code corresponds to a specific policy violation or error condition, with associated HTTP status, JSON-RPC code, trigger conditions, and example requests.

## Table of Reason Codes

| Code | HTTP Status | JSON-RPC Code | When it Fires | Example Request |
|------|-------------|---------------|---------------|-----------------|
| read_only | 403 | - | Policy is in read-only mode | `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` |
| tool_denied | 403 | - | Tool is explicitly denied in policy | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"denied_tool"}}` |
| tool_not_allowed | 403 | - | Tool is not in the allow list | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unknown_tool"}}` |
| arg_rule_violated | 400 | - | Argument violates policy rules | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"value":"<secret>"}}}` |
| params_unparseable | 400 | - | Request parameters cannot be parsed | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"invalid"}` |
| arg_key_ambiguous | 400 | - | Argument key is ambiguous (multiple matches) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"value":"test","Value":"test"}}}` |
| arg_required | 400 | - | Required argument is missing | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}` |
| arg_non_scalar | 400 | - | Argument is not a scalar (string, number, boolean) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"value":{"nested":"object"}}}}` |
| arg_number_unsupported | 400 | - | Argument number is not supported (too large/small) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"value":999999999999999999999999999999}}}` |
| batch_unsupported | 400 | - | Request is a batch but batch is not allowed | `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]` |
| invalid_utf8 | 400 | - | Request contains invalid UTF-8 sequences | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"invalid \xff utf8"}` |
| byte_order_mark | 400 | - | Request starts with a byte order mark | `\xef\xbb\xbf{"jsonrpc":"2.0","id":1,"method":"tools/list"}` |
| invalid_json | 400 | - | Request is not valid JSON | `not json` |
| invalid_message | 400 | - | JSON-RPC message is invalid (missing required fields) | `{"jsonrpc":"2.0","method":"tools/list"}` |
| ambiguous_keys | 400 | - | Request has ambiguous keys (case-insensitive collision) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"Value":"test","value":"test"}}}` |
| invalid_id | 400 | - | Request ID is invalid (null or not a string/number) | `{"jsonrpc":"2.0","id":null,"method":"tools/list"}` |
| ambiguous_params | 400 | - | Parameters are ambiguous (could be positional or named) | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"echo"}` |
| invalid_tool_call | 400 | - | Tool call structure is invalid | `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"invalid"}` |
| request_too_large | 413 | - | Request body exceeds size limit | Large request body (see requestlimit_test.go) |

## Notes

- Codes marked with `-` for JSON-RPC code do not have a JSON-RPC error code associated with them.
- Some codes (like `params_unparseable` and `request_too_large`) are only triggered in specific scenarios not covered by conformance tests.
- The HTTP status code indicates the general category of error, while the JSON-RPC code provides more specific error information when applicable.