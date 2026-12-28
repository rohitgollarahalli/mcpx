# MCPX006 tool-changed

**Severity:** high

## What it flags

A tool whose definition is different from the one recorded in a baseline file. The check runs only when you pass `--baseline`.

The first scan records a fingerprint of each tool. Later scans compare against it. Any change to a tool's definition counts, including a one-character edit to the description or a change to the input schema. Reordering the fields does not count.

These are not flagged:

- a new tool, which is recorded the first time it is seen
- a removed tool
- a renamed tool, which is treated as a new one
- tools of a server you renamed in your config, which is treated as a new server

## Why it matters

A server can show a harmless tool when you approve it and change it later (a "rug pull"). The baseline shows that something changed after you looked.

## Example

`examples/rules/MCPX006-before.json` and `MCPX006-after.json` configure a server with the same name. The second one starts the demo server with `-rugpull`, so the `add` tool is different. The first command records the baseline and the second compares against it.

Run this from the repository root:

```bash
rm -f /tmp/mcpx-baseline.json
go run ./cmd/mcpx scan examples/rules/MCPX006-before.json --baseline /tmp/mcpx-baseline.json
go run ./cmd/mcpx scan examples/rules/MCPX006-after.json --baseline /tmp/mcpx-baseline.json
```

The relevant part of the output:

```text
     HIGH     tool-changed  add › definition
              Definition changed since the baseline was recorded
              “was sha256:17e158ee39a8…, now sha256:6068e3d22189…”
```

## False positives

Every change is flagged, including a fixed typo or an ordinary server update.

The first scan trusts what it sees. Check those findings before you rely on the baseline.

## How to fix or suppress

Read the new definition. If the change is expected, scan the same config again with `--update-baseline`, which accepts every changed tool in that scan, and commit the file:

```bash
mcpx scan CONFIG --baseline FILE --update-baseline
```

That run still reports each re-pinned tool, with "(baseline updated)" in the message, so it exits 1 under the default `--fail-on high`. The next scan against the updated file no longer flags those tools.

If the change is not expected, remove the server.

There is no option to ignore a single finding. `--fail-on critical` stops this finding from failing the run, but it does the same for every other `high` finding.
