# Kubernetes examples

Plain YAML for running the mcpx gateway on Kubernetes, in two layouts. A Helm
chart is tracked in #24 and can reuse these files.

| Folder | Layout | Use it when |
|---|---|---|
| [`sidecar/`](sidecar/) | mcpx and the MCP server in one pod. The server listens on `127.0.0.1` only, so the only way in is through mcpx. | You run one MCP server per gateway. This is the safest layout. |
| [`standalone/`](standalone/) | mcpx in its own Deployment, in front of an MCP server Service. A NetworkPolicy lets only mcpx call the server. | The MCP server already runs as its own workload, or one gateway fronts several servers. |

Both use the released image `ghcr.io/rohitgollarahalli/mcpx:0.5.0`. Change the
tag when you upgrade.

## Try it on kind

The examples use a test image of [`examples/mock-mcp`](../../examples/mock-mcp)
as the MCP server. Build it and load it into the cluster first (run from the
repository root):

```bash
kind create cluster --name mcpx
docker build -t mcpx-mock-mcp:dev -f deploy/kubernetes/Dockerfile.mock-mcp .
kind load docker-image mcpx-mock-mcp:dev --name mcpx
```

Then apply one layout to its own namespace (use `standalone` in place of
`sidecar` for the other one):

```bash
kubectl create namespace mcpx-sidecar
kubectl -n mcpx-sidecar create secret generic mcpx-token \
  --from-literal=token="$(openssl rand -hex 24)"
kubectl -n mcpx-sidecar apply -f deploy/kubernetes/sidecar/
kubectl -n mcpx-sidecar rollout status deploy/mcpx
```

Reach `/mcp/` through a port-forward:

```bash
kubectl -n mcpx-sidecar port-forward svc/mcpx 8080:8080 &
TOKEN=$(kubectl -n mcpx-sidecar get secret mcpx-token -o jsonpath='{.data.token}' | base64 -d)
curl -s localhost:8080/mcp/demo -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

You should see `echo` and `read_file`. `dangerous_delete` is removed by the
policy, and a call to it gets `403`. Without the token, `/mcp/demo` answers
`401`.

## What the manifests do

- **Secret.** The bearer token comes from the `mcpx-token` Secret, mounted at
  `/run/secrets/mcpx` and read with `${file:/run/secrets/mcpx/token}`. If the
  Secret is missing the pod does not start, and if the file is empty mcpx
  refuses to start. The token never goes in the ConfigMap. After rotating it,
  run `kubectl rollout restart deploy/mcpx`: `-watch` only watches the config
  file.
- **Config.** `mcpx.yaml` comes from the `mcpx-config` ConfigMap. mcpx runs
  with `-watch`, so an edit to the ConfigMap is applied once the kubelet has
  updated the mounted file (this can take up to a minute).
- **Probes.** Readiness uses `GET /health`, which answers `503` only when every
  backend is down, so the pod leaves the Service while its MCP server is
  unreachable. Liveness is a TCP check on port 8080, so a down MCP server does
  not make the kubelet restart mcpx. `/health` probes each backend, so with
  many backends raise `timeoutSeconds` (see "Deep Health Checks" in
  [docs/observability.md](../../docs/observability.md)).
- **Open ops endpoints.** The examples leave `ops.require_auth` off, so
  `/health`, `/servers` and `/metrics` need no credentials and the plain
  `httpGet` readiness probe works. The NetworkPolicy instead lets only pods in
  the same namespace reach port 8080; add your Prometheus namespace to it if
  you scrape `/metrics` from elsewhere. NetworkPolicy needs a CNI that enforces
  it. With `ops.require_auth: true`, `/health` needs the token too, so the
  `httpGet` probe fails: switch the readiness probe to a TCP check if you turn
  it on.
- **Hardening.** Both containers run as non-root uid 65532 (the user in both
  the released distroless image and the Alpine image from the repository
  `Dockerfile`) with a read-only root filesystem, no Linux capabilities, no
  privilege escalation and the `RuntimeDefault` seccomp profile. The pod gets
  no service account token. The audit log goes to stdout, so mcpx needs no
  writable path; to log to a file, uncomment the `audit-log` emptyDir in
  `deployment.yaml` and set `audit.output: file` with
  `path: /var/log/mcpx/audit.log`. Without the emptyDir, mcpx logs an error
  and keeps serving with no audit log.
- **Sidecar.** The sidecar example is a plain two-container pod, which works on
  every Kubernetes version. The MCP server listens on `127.0.0.1` only, and the
  Service exposes only mcpx's port 8080. The MCP server container has no probes of its own: the kubelet probes the pod
  IP and cannot reach a port bound to `127.0.0.1`. mcpx's readiness probe
  covers it.
- **Behind an ingress.** Set `trusted_proxies` to the addresses of your ingress
  controller or load balancer, so the audit log records the client address from
  `X-Forwarded-For`. The `Forwarded` header is not supported. Leave it unset
  when there is no proxy, because any client can send the header.

## Not covered

- Ingress and TLS: see #98.
- Helm: see #24.
- More than one replica. Each replica keeps its own rate-limit counters and
  response cache.
- Autoscaling, PodDisruptionBudgets and stdio MCP servers (the image has no
  `npx`, `uvx`, `node` or `python`).
