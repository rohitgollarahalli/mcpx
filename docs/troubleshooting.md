# Troubleshooting

This page documents common startup, reload, authentication, policy, and proxy errors in `mcpx`, along with how to fix them. All config keys match [Configuration](configuration.md) and [Transports](transports.md). For the full policy and gateway reason-code table, see [Reason Codes](reason-codes.md).

## Startup and Configuration Errors

The startup examples below show the real output from running `mcpx -c <config.yaml>` against an invalid config.

### 1. Invalid Secret Reference

```text
ERROR failed to load config path=mcpx.yaml error="resolving secrets: auth.token: invalid secret reference ${env:} (use ${env:NAME} or ${file:PATH})"
```

**Cause:** A credential field (`servers[].headers`, `servers[].env`, `auth.token`, `auth.clients[].token`, or `tracing.headers`) uses `${...}` without a valid `env:` or `file:` argument (`internal/config/secrets.go:104`).

**Fix:** Use `${env:NAME}` or `${file:PATH}` (or escape a literal `${` as `$${`):

```yaml
auth:
  enabled: true
  type: bearer
  token: ${env:MCPX_TOKEN}
```

### 2. Unset Environment Variable or Empty Secret

```text
ERROR failed to load config path=mcpx.yaml error="resolving secrets: auth.token: environment variable \"MCPX_MISSING_VAR\" is not set"
```

Related errors:
- `reading secret file: ...` (`internal/config/secrets.go:117`)
- `secret ${...} resolved to an empty value` (`internal/config/secrets.go:124`)

**Cause:** `mcpx` fails closed if a referenced environment variable is unset, a secret file is unreadable, or the secret trims to an empty string.

**Fix:** Export the variable or verify the mounted file path and permissions before starting `mcpx`.

### 3. Plain HTTP OpenAPI Spec URL Refused

```text
ERROR failed to load config path=mcpx.yaml error="validating config: server \"api\": refusing to fetch spec http://example.com/openapi.json over plain http: anyone on the network path could rewrite the tools it defines; use https, or set openapi.allow_http_spec: true"
```

**Cause:** OpenAPI specs define the tool names and schemas exposed to MCP clients, so `mcpx` refuses plain `http://` spec URLs on non-loopback hosts by default (`internal/config/config.go:622`).

**Fix:** Use an `https://` spec URL, or explicitly opt in on a trusted network under `openapi`:

```yaml
servers:
  - name: api
    transport: openapi
    openapi:
      spec: https://api.example.com/openapi.json
      # allow_http_spec: true   # only if plain http on a trusted network is intentional
```

### 4. Invalid Rate Limit Configuration

```text
ERROR failed to load config path=mcpx.yaml error="validating config: rate_limit.rps must be positive (got 0.0)"
```

Related error: `rate_limit.burst must be positive (got ...)` (`internal/config/config.go:976`).

**Cause:** `rate_limit.enabled: true` requires positive `rps` and `burst` values (`docs/configuration.md:42`).

**Fix:** Set positive values under `rate_limit`:

```yaml
rate_limit:
  enabled: true
  rps: 100
  burst: 20
```

### 5. Invalid Size Limit (`limits.max_request_bytes`)

```text
ERROR failed to load config path=mcpx.yaml error="validating config: limits.max_request_bytes must not be negative (got -1)"
```

Related error: `limits.<field> must be at most <MaxLimitValue> (got ...)` (`internal/config/config.go:173`).

**Cause:** One of the `limits` fields (`max_tools_list_bytes`, `max_tools_per_server`, `max_response_bytes`, `max_sse_event_bytes`, `max_request_bytes`) is negative or exceeds the ceiling (`docs/configuration.md:55`).

**Fix:** Omit the field to keep the default or set a valid non-negative integer under `limits`:

```yaml
limits:
  max_request_bytes: 4194304  # 4 MiB
```

### 6. Backend TLS Configuration Requires `https://`

```text
ERROR failed to load config path=mcpx.yaml error="validating config: server \"up\": tls requires an https:// url (got \"http://example.com\")"
```

**Cause:** A server sets `tls:` while its `url` uses `http://` (or fails certificate/CA loading via `server "<name>": tls: ...`, `internal/config/config.go:877-884`).

**Fix:** Change the backend `url` to `https://` and verify any configured `ca_file`, `cert_file`, and `key_file` paths.

### 7. Config Reload Rejected (`SIGHUP` or `-watch`)

```text
ERROR reload failed, keeping previous config error="..."
```

(Or `config watch reload failed, keeping previous config` when `-watch` is active, `cmd/mcpx/main.go:231,246`.)

**Cause:** The updated YAML failed secret resolution or `Config.Validate()`. `mcpx` keeps serving the previous valid configuration.

**Fix:** Read the embedded `error="..."` cause, fix `mcpx.yaml`, and trigger another reload (`kill -HUP <pid>` or save the file in `-watch` mode).

## Request and Gateway Runtime Errors

### 8. Authentication Failures (HTTP `401`)

- `missing Authorization header` (`internal/auth/auth.go:35`)
- `missing bearer token` (`internal/auth/auth.go:55`)
- `invalid token` / `invalid API key` (`internal/auth/auth.go:40,47,61`)

**Cause:** `auth.enabled: true` is active and the client omitted credentials, sent a wrong bearer token / API key (`X-API-Key` or custom `auth.header`), or presented a JWT failing OAuth audience/JWKS validation.

**Fix:** Verify `auth.type` (`bearer`, `api_key`, `oauth`, or `none`) and check the client's header and token/audience settings.

### 9. Unknown Server Name (HTTP `404`)

- `unknown server: <name>` (`internal/proxy/proxy.go:269`)

**Cause:** Request path `/mcp/<name>` does not match any `servers[].name` in `mcpx.yaml`.

**Fix:** Query `GET /servers` to list configured server names and check the request path.

### 10. Policy Denials (`403`) and Gateway Rejections (`400`)

- **HTTP `403` (JSON-RPC `-32600`):** Policy denied the call with reason codes `read_only`, `tool_denied`, `tool_not_allowed`, `arg_key_ambiguous`, `arg_required`, `arg_non_scalar`, `arg_rule_violated`, or `arg_number_unsupported` (`internal/proxy/proxy.go:321`).
- **HTTP `400` (JSON-RPC `-32700`, `-32600`, or `-32602`):** Fail-closed screening rejected malformed input (`invalid_utf8`, `byte_order_mark`, `invalid_json`, `batch_unsupported`, `invalid_message`, `ambiguous_keys`, `invalid_id`, `ambiguous_params`, or `invalid_tool_call`).

**Fix:** Inspect the `error.message` reason code and look up exact examples and JSON-RPC codes in [Reason Codes](reason-codes.md).

### 11. Request Body Too Large (HTTP `413`)

- `request_too_large: request body is larger than limits.max_request_bytes (<bytes> bytes)` (JSON-RPC `-32600`, `id: null`, `internal/proxy/requestlimit.go:74,86`)

**Cause:** The client request body exceeded `limits.max_request_bytes` (default 4 MiB).

**Fix:** Send a smaller request body or raise `limits.max_request_bytes` in `mcpx.yaml`.

### 12. Rate Limit Exceeded (HTTP `429`)

- `rate limit exceeded` (`internal/ratelimit/ratelimit.go:50`)
- `rate limit exceeded for tool: <tool>` (JSON-RPC `-32000`, `internal/ratelimit/ratelimit.go:78`)

**Cause:** Global (`rate_limit.rps` / `burst`) or per-tool (`rate_limit.tool_rps` / `tool_burst`) token bucket exhausted.

**Fix:** Back off client retries or raise `rate_limit` settings in `mcpx.yaml`.

### 13. Circuit Breaker Open (HTTP `503`)

- `server "<name>" temporarily unavailable (circuit open)` (JSON-RPC `-32000`, `internal/proxy/proxy.go:355-357`)

**Cause:** Repeated backend failures (`5xx` or transport errors) tripped `circuit_breaker` (`failure_threshold`).

**Fix:** Check backend health via `GET /health` and wait for `circuit_breaker.cooldown` before half-open probes resume.

### 14. Upstream Backend / TLS / Timeout Errors (HTTP `502`)

- `upstream error: <err>` (`internal/proxy/proxy.go:155,686,704`) — covers upstream connection refused, dial timeouts, and backend TLS/mTLS handshake failures.
- `timed out waiting for the tools/list reply (inspection.tools_list_timeout)` (`internal/proxy/toolslist.go:56`).
- `reply lists <N> tools, more than limits.max_tools_per_server (<limit>)` (`internal/proxy/toolslist.go:546`).

**Fix:** Verify the backend URL/command is reachable, check `servers[].tls` (`ca_file`, `cert_file`, `key_file`, `server_name`), or adjust `servers[].request_timeout`, `inspection.tools_list_timeout`, and `limits.max_tools_per_server`.
