# MCPX014 unpinned-package

**Severity:** medium

## What it flags

A server in your config that is started through a tool that downloads it on demand, without naming a fixed version. The rule covers `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, `pipx run`, `docker run` and `podman run`.

| Flagged | Not flagged |
|---|---|
| `package` or `package@latest` | `package@1.2.3` |
| `package@^1.0.0` or `package@1` (npm) | `package==1.2.3` (Python) |
| `image` or `image:latest` | `image:1.4.2` or `image@sha256:<digest>` |

Other ways of starting a server are not checked, for example `npm exec`, `go run`, `node server.js`, or a command wrapped in `sh -c`. Local paths and git or URL addresses are not flagged.

## Why it matters

Without a fixed version, you don't control which release runs. It may be whatever was newest when the package was first fetched, or the newest one today, and it runs with your user's permissions. A hijacked release could run before any tool is listed.

## Example

`examples/rules/MCPX014.json` starts a Docker image tagged `latest`. The address ends in `.invalid`, which never exists, so nothing is downloaded. The scan reports that the server could not be scanned, which is expected: this rule only reads the config.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX014.json
```

The relevant part of the output:

```text
     MEDIUM   unpinned-package  config.args
              docker run runs the latest published image "registry.example.invalid/demo/mcp-server" on every start; pin a version: registry.example.invalid/demo/mcp-server:<version> or registry.example.invalid/demo/mcp-server@sha256:<digest>
```

## False positives

A package you publish yourself, and mean to update automatically, is still flagged.

A passing result is not proof of safety. A Docker tag other than `latest`, such as `stable`, is not flagged even though the publisher can move it.

## How to fix or suppress

Name an exact version, such as `package@1.2.3`, `package==1.2.3` or `image@sha256:<digest>`.

There is no option to ignore a single finding. A `medium` finding does not fail the run with the default `--fail-on high`.
