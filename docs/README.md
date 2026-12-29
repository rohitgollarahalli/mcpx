# mcpx documentation

Start with the [README](https://github.com/rohitgollarahalli/mcpx/blob/main/README.md) to scan your MCP servers, then [Install](install.md) and the [gateway guide](gateway.md).

| Page | Covers |
|---|---|
| [Install and try mcpx](install.md) | Run `mcpx scan` without installing (Go, Docker, Homebrew), then every way to install, with checksums and Docker notes |
| [Running the gateway](gateway.md) | What the gateway does, a five-step quick start, features, endpoints |
| [Status and limits](limits.md) | What mcpx does not do |
| [Configuration](configuration.md) | The config file, flags, reloading, auth, secrets, TLS, rate limits, CORS, circuit breaker, cache |
| [Policy and tool integrity](policy.md) | Allow and deny lists, argument rules, per-client policies, tool pinning |
| [Transports and size limits](transports.md) | Streaming, stdio servers, OpenAPI backends, request and reply limits |
| [Observability](observability.md) | Metrics, Grafana, tracing, health checks, audit log |
| [Suggest allow_tools](suggest.md) | `mcpx suggest`: build an `allow_tools` list from the audit log |
| [Scanning](scanning.md) | `mcpx scan` and its flags and the GitHub Action |
| [Upgrading from 0.4.x](https://github.com/rohitgollarahalli/mcpx/blob/main/CHANGELOG.md#upgrading-from-04x) | The one change in 0.5.0 that can stop a config from loading, and its fix |
| [Upgrading from 0.3.x](https://github.com/rohitgollarahalli/mcpx/blob/main/CHANGELOG.md#upgrading-from-03x) | The changes in 0.4.0 most likely to break an existing setup, and the one-line fix for each |
| [Scan rules](scan-rules.md) | Every scan rule and how to fix a finding |
| [Security model](security-model.md) | What mcpx defends against and what it does not |
| [Architecture](architecture.md) | Endpoints, request path, code layout |
| [Comparison](comparison.md) | mcpx next to other MCP scanners and gateways |
