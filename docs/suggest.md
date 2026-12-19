# Building allow_tools from the audit log

The smallest safe tool list is the one an agent really uses. `mcpx suggest` reads your [audit log](observability.md#audit-logging) and shows which tools were called, so you can shrink `allow_tools` to match.

```bash
mcpx suggest --audit /var/log/mcpx/audit.log --config mcpx.yaml
```

It only reads files. It makes no network connection and never edits your config: you copy the block you want by hand.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--audit <file>` | required | Audit log, one JSON entry per line. Point it at a rotated or partial file if you like. |
| `--since <window>` | `30d` | How far back to look from now: whole days (`30d`) or a Go duration (`36h`, `90m`). |
| `--config <file>` | none | An mcpx config. Adds the tools listed in `allow_tools` that were never called. |

`--config` only reads server names and `policy.allow_tools` from the file. It does not validate the config, fetch OpenAPI spec URLs or resolve `${env:...}` / `${file:...}` references, so it works on a machine that has only the logs.

Exit status is 0 on success and 2 on bad usage or a file that cannot be read.

## What is counted

Only `tools/call` entries inside the window, per server and tool:

- **calls**: every entry, allowed or denied.
- **denied**: entries with `allowed: false`. This includes calls blocked by result inspection, which are logged as `allowed: false` with status 200.
- **errors**: entries the gateway let through (`allowed: true`) whose `status_code` is 400 or more. A denied call is not also counted as an error. An allowed call with no `status_code` counts as a success.
- **error rate**: errors divided by calls.

A tool that was only ever denied, or whose every allowed call came back as an error, is not suggested; the failed-only ones are listed separately as "Only failed calls, not suggested". A tool that was denied but is named in `allow_tools` still counts as called, so it is not reported as unused.

Lines that are not valid JSON, have no usable timestamp (the gateway writes `time`; `timestamp` is accepted too), have no server name, are dated more than 5 minutes in the future, are cut off, or are longer than 1 MiB are skipped and the count is printed (with the number of future-dated ones). Lines that are not audit entries at all, such as other log output when `audit.output` is stdout, are counted the same way.

The suggestion covers server-level `policy.allow_tools` only. Per-client overrides in `clients.*.servers.*.policy` are not considered, and `--config` compares against server-level lists only.

Every suggested tool name is written as a double-quoted YAML string, so it pastes back exactly. A tool name with control or format characters (newlines, tabs, bidi overrides, zero-width characters), noncharacters or invalid UTF-8 is never suggested; it is listed under "Skipped: unsafe tool name" with the name escaped. The audit log cuts tool names at 128 bytes and ends them with `...`; such a name matches no real tool, so it is not counted or suggested and is listed under "truncated in the audit log". Entries outside the window are ignored without being counted as skipped.

## Example

```
$ mcpx suggest --audit audit.log --config mcpx.yaml
Audit log: 7 tools/call entries in the last 30d, 4 line(s) skipped as unusable (0 dated in the future).

SERVER  TOOL         CALLS  DENIED  ERRORS  ERROR RATE
fs      read_file    3      0       1       33%
gh      search       2      0       0       0%
fs      delete_file  1      1       0       0%
fs      list_dir     1      0       0       0%

Listed in allow_tools but never called in the window:
  fs: write_file
  gh: create_issue

Suggested allow_tools (tools called and allowed at least once; copy by hand, mcpx does not edit your config):

  # server: fs
  allow_tools:
    - "list_dir"
    - "read_file"

  # server: gh
  allow_tools:
    - "search"
```

Paste a block under the server's `policy:` in `mcpx.yaml`, then reload.

## Limits

The log only shows what happened in the window. A tool used once a quarter will look unused in 30 days, so use a window that covers your real usage (`--since 90d`) and review the list before you apply it. Audit entries are written only for requests that reach the gateway, so calls rejected earlier (for example a failed login) are not in it.
