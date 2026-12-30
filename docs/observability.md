# Observability

mcpx exposes metrics, traces, health checks and an audit log.

## Prometheus Metrics

`GET /metrics` exposes request counts, latencies, tool usage, policy decisions, auth failures and rate-limit hits in the Prometheus text format. Any Prometheus-compatible system can scrape it. The endpoint does not require credentials by default, so keep it off the public network, or set `ops.require_auth: true` to put it behind the gateway auth and have Prometheus send a bearer token (see [`deploy/prometheus/prometheus.yml`](https://github.com/rohitgollarahalli/mcpx/blob/main/deploy/prometheus/prometheus.yml)).

```
mcpx_info{version="0.5.0",commit="abc1234"} 1
mcpx_requests_total{server="filesystem",method="tools/call",status_code="2xx"} 42
mcpx_tool_calls_total{server="filesystem",tool="read_file",decision="allow",client="ci-bot"} 38
mcpx_request_duration_ms_bucket{server="filesystem",le="50"} 35
mcpx_auth_failures_total 3
mcpx_rate_limit_hits_total 1
mcpx_breaker_trips_total 1
mcpx_breaker_state{server="database"} 1
mcpx_cache_lookups_total{server="docs",tool="search_docs",result="hit"} 17
mcpx_cache_entries 24
mcpx_dlp_findings_total{server="docs",direction="result",rule="aws_access_key_id",action="redact"} 2
```

`mcpx_info` is always `1`; its labels carry the build. `version` is the version `mcpx version` prints, without the leading `v`, the same value as `version` in `/health` and in the startup log. `commit` is the commit `mcpx version` prints, or `none` when the build has no commit recorded. A build with no version reports `version="dev"`. For such a build `mcpx version` prints only `mcpx dev`, and `/health` and the startup log carry no commit, so `/metrics` is the one place its commit shows (when the build recorded one). In both values ASCII control characters (U+0000-U+001F and DEL) become spaces, except a line feed, which is escaped. Use it to see which build each gateway runs, for example `count by (version) (mcpx_info)`.

**Label cardinality.** `/metrics` is open to anyone who can reach the gateway, and tool names come from the client, so the `tool` label is bounded. `mcpx_cache_lookups_total` only sees tools with a cache rule, which the operator configures, so it needs just the cap below; the listed-tools rule applies to `mcpx_tool_calls_total`:

- With `inspection.tool_integrity` set to `warn` or `enforce`, a tool gets its own series only while it is in the server's latest `tools/list`. Calls to any other name, including calls refused as `tool_not_pinned` and calls made before the first `tools/list`, are counted under `tool="other"`. A tool that a later `tools/list` leaves out moves to `other` for new calls; its old series stays until restart.
- Whatever the mode, each server has at most 256 distinct tool labels. Further names fold into `tool="other"`. The first 256 names win, so with pinning off a client can use up the budget with made-up names and push real tools it had not yet called into `other`; turn pinning on to prevent that. A server that lists more than 256 tools also has its later-called tools folded into `other`.
- A tool name longer than 128 bytes is counted as `other` too, even if listed. A real tool named `other` shares that series.
- Other labels: `client` is a configured client or OAuth subject, and `rule` in `mcpx_dlp_findings_total` is a built-in or configured rule id. The rate-limit and auth counters carry no labels. The `server` label of `mcpx_requests_total` and `mcpx_request_duration_ms_*` (which has no `method` label) is a configured server name, or `unknown` for any other path. The `method` label is the value of the `Mcp-Method` request header (MCP 2026-07-28) when it is an MCP method from the specification. When a request has no `Mcp-Method` header, the older `X-MCP-Method` header is read the same way, so a client that sends both is labelled by `Mcp-Method`. Both headers are supplied by the client: the gateway refuses a request whose `Mcp-Method` disagrees with the body, but the refusal is still counted under the header's method, and `X-MCP-Method` is not checked against the body. Otherwise the label is the HTTP method (`GET`, `POST`, ...), else `OTHER`. Do not name a server `unknown`: its series would merge with the fallback.

Dashboards that list or filter by tool will now show `other` as one more entry. Calls refused as `tool_not_pinned` used to be missing from `mcpx_tool_calls_total`; they now appear as `tool="other",decision="deny"`, so deny-rate panels can rise when clients probe unknown names.

**Grafana dashboard.** A ready-made dashboard ships in [`deploy/grafana/dashboards/mcpx.json`](https://github.com/rohitgollarahalli/mcpx/blob/main/deploy/grafana/dashboards/mcpx.json): request rate, 5xx ratio, p50/p95/p99 latency, allow-vs-deny policy decisions, top and denied tools (per client), auth failures, rate-limit hits, circuit-breaker state, and cache hit ratio, all filterable by server. To see it running against the demo:

```bash
docker compose --profile observability up --build
open http://localhost:3000        # Grafana, dashboard pre-loaded (admin/admin to edit)
```

Already running Prometheus + Grafana? Point Prometheus at mcpx's `/metrics` (see [`deploy/prometheus/prometheus.yml`](https://github.com/rohitgollarahalli/mcpx/blob/main/deploy/prometheus/prometheus.yml)), then import the JSON via **Dashboards → New → Import** and pick your Prometheus datasource. A unit test fails if a panel queries a metric the gateway no longer exposes, so the dashboard can't silently rot.

## Alerts

Ready-made Prometheus rules ship in [`deploy/prometheus/alerts.yml`](https://github.com/rohitgollarahalli/mcpx/blob/main/deploy/prometheus/alerts.yml). Thresholds are starting points; tune them for your traffic and latency expectations.

| Alert | Fires when | Severity |
|---|---|---|
| `McpxDown` | Prometheus cannot scrape mcpx for 2 minutes. | critical |
| `McpxBackendBreakerOpen` | A backend's circuit breaker stays open for 2 minutes. | critical |
| `McpxHighErrorRatio` | More than 5% of a backend's requests return 5xx over the last 10 minutes, with at least 20 estimated requests in that window; both conditions hold for 5 minutes. | warning |
| `McpxPolicyDenialsSpike` | A backend's denial rate over the last 5 minutes exceeds 3 times its rate over the preceding 30 minutes, with at least 10 estimated denials in the last 5 minutes. A missing baseline is treated as zero. | warning |
| `McpxAuthFailures` | More than 10 estimated authentication failures per 5-minute window, sustained for 5 minutes. | warning |
| `McpxSecretsInTraffic` | A DLP finding counter increases within the last 5 minutes. | critical |
| `McpxSlowRequests` | A backend's estimated p95 latency over 5-minute windows stays above 1,000 milliseconds for 10 minutes. | warning |

The rules keep each gateway instance separate. DLP counters appear only after a finding; an increase needs at least two scraped samples, so the first finding in a new series can be missed.

`mcpx_breaker_state` is read at scrape time. Once a breaker's cooldown has passed it reports `2` (half-open), even on an idle backend that has had no request since, because the next request is admitted as a probe; the scrape itself does not change the breaker. On an idle backend, `McpxBackendBreakerOpen` therefore stops firing when the cooldown ends.

A backend that is really down but still gets requests flips between `1` and `2`: the gauge reads `2` from the end of each cooldown until the next request's probe fails. The shipped rule therefore alerts on `min_over_time(mcpx_breaker_state[1m]) == 1` for 2 minutes rather than on the raw value. Two things follow:

- The window must be longer than the breaker cooldown (30s by default). If you raise `cooldown`, widen the window to match.
- A down backend that gets much less than one request per window (here, one a minute) can still be missed, because most of each window is spent half-open waiting for a probe. Watch the backend's own health or error rate for such low-traffic servers.

`mcpx_request_duration_ms` measures request and response calls: the time from the request arriving to the response finishing. Standalone event streams, a GET answered with `text/event-stream` (Server-Sent Events), are left out, because such a stream can stay open for minutes and would push the histogram into its `+Inf` bucket and make `McpxSlowRequests` fire even when tool calls are fast. These streams are still counted in `mcpx_requests_total`. A response is treated as a stream when its `Content-Type` is `text/event-stream` at the time the headers are sent. Tool calls are always measured, including a POST that the backend answers over SSE: the MCP Streamable HTTP transport says the server should close that stream once it has sent the JSON-RPC response, so its duration is the call's latency. A backend that keeps a POST stream open after its response will show up as slow.

The Compose demo loads the rules automatically:

```bash
docker compose --profile observability up --build
open http://localhost:9090/alerts
```

For an existing Prometheus, copy or mount `alerts.yml` to `/etc/prometheus/alerts.yml` on the Prometheus host or inside its container. Add this top-level entry to its configuration (or append the path to an existing `rule_files` list):

```yaml
rule_files:
  - /etc/prometheus/alerts.yml
```

Scrape mcpx's `/metrics` with `job_name: mcpx`, or update the rules' `job="mcpx"` selectors to match your scrape job. Reload or restart Prometheus, then check its `/alerts` page.

## Distributed Tracing (OpenTelemetry)

Emit one OpenTelemetry span per request, exported over **OTLP/HTTP** to Jaeger, Tempo, Grafana, or any OTLP collector. Each request produces a root `mcpx.request` span with child spans for policy evaluation (`mcpx.policy`) and the backend call (`mcpx.proxy`), tagged with the server, MCP method, tool, client, and allow/deny decision. Inbound W3C `traceparent` headers are honored and trace context is propagated to instrumented HTTP backends, so a single trace spans the caller, the gateway, and the upstream server.

```yaml
tracing:
  enabled: true
  exporter: otlp            # otlp (OTLP/HTTP, default) | stdout (debug)
  endpoint: localhost:4318  # OTLP/HTTP collector as host:port, no scheme or path
  service_name: mcpx        # optional (default "mcpx")
  sample_ratio: 1.0         # optional, 0.0-1.0 (default 1.0)
  insecure: true            # optional, plain HTTP; set false for TLS
  headers:                  # optional, e.g. auth for a hosted collector
    authorization: "Bearer ..."
```

Tracing is strictly opt-in: when disabled (the default) it is a no-op with negligible overhead, and no exporter connection is made. It uses the OTLP/HTTP exporter (not gRPC) to keep the binary lean. Settings are read once at startup, so changing them needs a restart.

## Deep Health Checks

`/health` probes each backend server and reports individual status, latency, and policy configuration. Returns `degraded` when some backends are down, `unhealthy` when all are down. The probe does not follow redirects (a `3xx` answer counts as alive), runs at most 8 probes at a time, and the report is reused for 3 seconds, and each probe has 5 seconds from when it starts; with many servers a caller can therefore wait up to (servers / 8 rounded down + 1) x 5 s + 5 s for a report (50 s for 80 servers), so give a load balancer probe a timeout to match or probe a separate path, so frequent callers share one round of probes and `checked_at` can be up to 3 seconds old.

A stdio server has no URL to probe, so `/health` reports the state of its child process: healthy while it runs, and unhealthy, with the error, when it could not be started or has exited. It becomes healthy again once a later request has restarted it. A server that has not been called yet has no process (children are started on the first request) and counts as healthy, so a wrong `command` shows up only after the first call.

```json
{
  "status": "degraded",
  "servers": [
    {"name": "filesystem", "healthy": true, "latency_ms": 2.1},
    {"name": "database", "healthy": false, "error": "unreachable: connection refused"}
  ]
}
```

## Audit Logging

Every request that reaches the gateway is logged as one JSON object with the server name, method, tool name, authenticated client, client IP, policy decision (`allowed`, with a `reason` when denied), cache outcome, status code and latency. A tool name, JSON-RPC method, reason, path or HTTP method longer than 128, 128, 512, 512 or 32 bytes is cut so that the value is at most that long, ending in `...` (on a character boundary). An entry also carries `path` when the request went to a sub-path of the server's URL, and `http_method` when it was not a JSON-RPC message. With `inspection.dlp` on, an entry that had findings also carries `dlp`, a count per rule id (`"dlp":{"aws_access_key_id":1}`); the matched text is never logged. Requests rejected earlier in the chain are not audited: an authentication failure (`401`) or a rate-limit rejection (`429`) shows up only in the metrics (`mcpx_auth_failures_total`, `mcpx_rate_limit_hits_total`). A GET-body rejection (`400`) also happens before the gateway and is not audited. Every response carries an `X-Request-ID` for correlation.

All gateway-generated errors use either the plain JSON
envelope `{"error":{"code":...,"message":...}}` or a
JSON-RPC error. Refusals before body reading, including
authentication and global token-bucket rate limiting,
use the plain envelope. Concurrency-limit rejections
(`429`) and GET-with-body rejections (`400`) also use
the plain envelope, even though the bounded request
body has already been read.

```yaml
audit:
  enabled: true
  output: stdout                    # "stdout" (default) or "file"
  # path: /var/log/mcpx/audit.log   # required when output is "file"
```

Entries are always JSON. Any `output` other than `file` writes to stdout. A file is opened in append mode. If mcpx creates it, the mode is `0600` (before the umask, which can only remove bits); a file that already exists keeps its mode.

If the file can't be opened at startup, mcpx logs `failed to initialize audit logger, continuing without audit` and serves requests without an audit log, so check the startup log. On a reload it is an error instead: the reload is rejected, and the running config and its audit log stay in use. This also holds when mcpx started without its audit log: every reload is rejected until the file can be opened or the `audit` settings change.
