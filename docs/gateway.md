# Running mcpx as a gateway

This is part two of mcpx: after `mcpx scan` shows what is wrong, the gateway sits in front of your MCP servers and enforces rules. Scanning is covered in [Scanning](scanning.md).

## What mcpx does

[MCP](https://modelcontextprotocol.io/) servers give AI assistants real tools: reading files, querying a database, calling an API. By default, any client that connects can call any tool, with any input, as often as it likes. There is no login, no limit and no record of what happened.

mcpx is a gateway that sits in front of your MCP servers and closes that gap:

- **Auth:** only clients with a valid token, API key or OAuth 2.1 JWT get in.
- **Policy:** you decide which tools each client may call, and with which arguments.
- **Rate limiting:** global and per-tool request rates, plus an optional global concurrency cap.
- **Audit and metrics:** a JSON log of who called what and whether it was allowed, plus Prometheus metrics and OpenTelemetry traces.
- **Tool integrity:** mcpx notices when a server quietly changes a tool you already approved (a "rug pull").

It is one binary and one YAML file. You point your AI clients at mcpx instead of at your servers, and your servers do not change. It is for developers and small teams who run MCP servers behind Claude, Cursor, VS Code or their own agents and want controls before going to production.

```
MCP client (Claude, Cursor, ...)
      |
      v
  +--------+
  |  mcpx  |   auth, rate limit, policy, audit, metrics, tracing, tool integrity
  +--------+
      |
  +---+--------+
  v            v
Server A    Server B
(filesystem)  (database)
```

## Quick start

This runs a gateway in front of a mock MCP server from this repository. You need Git and Go 1.26 or newer, and it takes a few minutes.

**1. Build mcpx and start the mock server.**

```bash
git clone https://github.com/rohitgollarahalli/mcpx && cd mcpx
go build -o mcpx ./cmd/mcpx
go run ./examples/mock-mcp &        # mock MCP server on :3001
```

The mock offers three tools: `echo`, `read_file` and `dangerous_delete`.

**2. Start the gateway.**

```bash
./mcpx -c examples/demo.yaml        # gateway on :8080
```

Run `mcpx --help` (or `mcpx help`) to list the commands and gateway flags.

On this first run the gateway logs a warning that auth is off and there is no Host check, so a web page could reach it through DNS rebinding. That is expected for a local demo; step 4 turns auth on, and [Host check](configuration.md#host-check-dns-rebinding) explains `allowed_hosts`.

[`examples/demo.yaml`](https://github.com/rohitgollarahalli/mcpx/blob/main/examples/demo.yaml) forwards `/mcp/demo` to the mock and denies `dangerous_delete`.

**3. Talk to the mock through the gateway.** In a second terminal. A real client starts with `initialize`; the mock does not require it, but it works the same way:

```bash
curl -s localhost:8080/mcp/demo \
  -d '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"quickstart","version":"0"}}}' | jq -r '.result.serverInfo.name'
# mock-mcp

curl -s localhost:8080/mcp/demo \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq '.result.tools[].name'
# "echo"
# "read_file"                       <- dangerous_delete is hidden by policy

curl -s -w '\nHTTP %{http_code}\n' localhost:8080/mcp/demo \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dangerous_delete"}}'
# {"jsonrpc":"2.0","id":2,"error":{"code":-32600,"message":"tool \"dangerous_delete\" is denied on server \"demo\""}}
# HTTP 403
```

The gateway also wrote an audit line for each request to its terminal.

**4. Require a token.** Stop the gateway, save this as `secure.yaml`, and start it again with a token in the environment. Run the `curl` commands in a second terminal where `MCPX_TOKEN` is also set.

```yaml
listen: ":8080"

servers:
  - name: demo
    url: http://localhost:3001
    policy:
      deny_tools: [dangerous_delete]

auth:
  enabled: true
  type: bearer
  token: ${env:MCPX_TOKEN}

audit:
  enabled: true
  output: stdout

inspection:
  tool_integrity: enforce    # drop a tool if its definition changes
  filter_tools_list: true    # hide denied tools from clients
```

```bash
export MCPX_TOKEN=change-me
./mcpx -c secure.yaml
```

```bash
export MCPX_TOKEN=change-me           # in the second terminal
curl -s localhost:8080/mcp/demo -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# {"error":{"code":"unauthorized","message":"missing Authorization header"}}

curl -s -H "Authorization: Bearer $MCPX_TOKEN" localhost:8080/mcp/demo \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq '.result.tools[].name'
```

**5. Use your own servers.** Replace the `servers` entry with your backends, and point each client at `http://localhost:8080/mcp/<server name>` instead of at the server. Local stdio servers (`npx ...`, `uvx ...`) work too. See [Configuration](configuration.md) and [Transports](transports.md).

No Go? `docker compose up --build` starts the same demo, with the mock and gateway in containers. To see metrics in Grafana as well, add `--profile observability` (see [Observability](observability.md)).

## Features

| Feature | What it does | Docs |
|---|---|---|
| Authentication | Bearer token, API key, or OAuth 2.1 (JWT with audience binding, RFC 8707, and RFC 9728 metadata) | [Configuration](configuration.md#authentication) |
| Secret injection | Backend credentials stay in the gateway; `${env:NAME}` and `${file:PATH}` references | [Configuration](configuration.md#secret-injection) |
| Backend TLS and mTLS | Private CAs, client certificates, minimum TLS version | [Configuration](configuration.md#backend-tls-and-mtls) |
| Tool policy | Allow, deny and read-only per server; hides denied tools from `tools/list` | [Policy](policy.md#tool-level-access-control) |
| Argument rules | Constrain what a tool may be called with (`equals`, `one_of`, `prefix`, `suffix`, `regex`, `required`, `deny_internal_urls`) | [Policy](policy.md#argument-level-rules) |
| Per-client policies | Each caller gets an identity and a narrower policy | [Policy](policy.md#per-client-policies) |
| Tool integrity pinning | Hashes each tool's full schema and flags or drops changes | [Policy](policy.md#tool-integrity-pinning) |
| Secret and PII detection | Opt-in: finds known token formats, private keys and checksummed numbers in tool arguments and results; block, redact or warn | [Configuration](configuration.md#secret-and-pii-detection) |
| Rate limiting | Global and per-tool token buckets, plus an optional global concurrency cap | [Configuration](configuration.md#rate-limiting) |
| Circuit breaker | Fails fast with `503` when a backend keeps failing | [Configuration](configuration.md#circuit-breaker) |
| Response caching | Opt-in per tool, never caches errors or anything a client may not call | [Configuration](configuration.md#response-caching) |
| Streaming | Streamable HTTP (SSE) passes through unbuffered | [Transports](transports.md#streaming-sse) |
| Stdio servers | Spawns and bridges local MCP servers (`npx`, `uvx`) | [Transports](transports.md#stdio-transport-local-mcp-servers) |
| OpenAPI to MCP | Turns any OpenAPI 3.x REST API into MCP tools | [Transports](transports.md#openapi--mcp-any-rest-api-no-mcp-server-needed) |
| Size limits | Caps on request bodies, replies and events | [Transports](transports.md#size-limits) |
| Observability | Prometheus metrics, a Grafana dashboard, OpenTelemetry traces, deep `/health`, JSON audit log | [Observability](observability.md) |
| Hot reload | `SIGHUP` or `-watch` reloads the config with no downtime | [Configuration](configuration.md#running-and-reloading) |
| Scanner | `mcpx scan` finds poisoned tools in your existing setup | [Scanning](scanning.md) |

How mcpx compares with other MCP gateways: [Comparison](comparison.md).

## Configuration

Everything lives in one YAML file. Every section is optional. A small example:

```yaml
listen: ":8080"

servers:
  - name: filesystem                 # served at /mcp/filesystem
    url: http://localhost:3001
    policy:
      allow_tools: [read_file, list_directory]
      deny_tools: [write_file, delete_file]

  - name: github                     # a local stdio server, started by the gateway
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-github"]
    env:
      GITHUB_PERSONAL_ACCESS_TOKEN: ${env:GITHUB_TOKEN}

auth:
  enabled: true
  type: bearer
  token: ${env:MCPX_TOKEN}

rate_limit:
  enabled: true
  rps: 100
  burst: 20

audit:
  enabled: true
  output: stdout

inspection:
  tool_integrity: enforce            # off | warn | enforce
  filter_tools_list: true
  tool_results: warn                 # off | warn | enforce: scan tools/call replies for hidden text and injection phrases
```

`${env:NAME}` reads an environment variable, and mcpx refuses to start if it is unset, so export `MCPX_TOKEN` and `GITHUB_TOKEN` first. The full example, every setting and the `-c`, `-watch` and `SIGHUP` options are in [Configuration](configuration.md). The repository's [`mcpx.yaml`](https://github.com/rohitgollarahalli/mcpx/blob/main/mcpx.yaml) is a commented reference, and [`examples/`](https://github.com/rohitgollarahalli/mcpx/tree/main/examples/) has more configs.

The gateway serves these endpoints:

| Endpoint | Description |
|---|---|
| `POST /mcp/{server}` | Proxy MCP JSON-RPC requests to the named backend |
| `GET /health` | Per-backend health check |
| `GET /servers` | List the registered backends |
| `GET /metrics` | Prometheus metrics |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 metadata (only when `auth.type: oauth`) |

By default only `/mcp/` requires credentials: `/health`, `/servers` and `/metrics` are open, so keep them off the public network or set `ops.require_auth: true` to put them behind the same auth (see [Configuration](configuration.md#protecting-health-servers-and-metrics)). The audit `client_ip` is the peer address without the port. Behind a load balancer, set `trusted_proxies` so it is read from `X-Forwarded-For` instead (see [Configuration](configuration.md#client-ip-behind-a-proxy)); the `Forwarded` header is not supported. To scrape `/metrics` with credentials, see [`deploy/prometheus/prometheus.yml`](https://github.com/rohitgollarahalli/mcpx/blob/main/deploy/prometheus/prometheus.yml).
