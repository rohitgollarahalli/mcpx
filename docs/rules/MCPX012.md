# MCPX012 high-risk-capability

**Severity:** info

## What it flags

A tool that may be able to run commands, delete data or move money. A tool is flagged if either:

- its name contains a risky word such as `exec`, `shell`, `delete`, `drop`, `transfer` or `send_email`, or
- the server marks it with the `destructiveHint` annotation.

For MCPX012, the nested `destructiveHint` key is matched case-insensitively,
so `DestructiveHint`, `destructivehint` and `DESTRUCTIVEHINT` can trigger the
finding when the value is the boolean `true`. This compatibility rule applies
only to MCPX012. MCPX016's `readOnlyHint` lookup and MCPX018's standard
annotation validation continue to require exact-case keys.

The two cases have different messages.

## Why it matters

These tools can cause the most damage if the model is tricked or makes a mistake. This finding is information, not proof of an attack.

## Example

The demo `utils` server has two such tools. The text report combines them into one line. Add `--verbose` to list each tool.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/scan/mcp.json
```

The relevant part of the output:

```text
     INFO     high-risk-capability  2 tools: run_shell_command, send_email
              Tool name suggests it can run commands, delete data, or move money; restrict it with an mcpx policy
```

## False positives

A harmless tool such as `remove_filter` is flagged because of its name. Some servers set `destructiveHint` on every tool that is not read-only, so treat that mark as the server's claim.

The name check looks for words separated by `_`, `-` or `.`, so `delete_file` is flagged. Some camelCase names, such as `deleteFile`, are not split into words and are not flagged.

## How to fix or suppress

Keep the tool if you need it, and use an mcpx policy to restrict or deny it.

There is no option to ignore a single finding. `--min-severity low` hides `info` findings from the text and Markdown reports, but they are still counted. They do not fail the run at the default `--fail-on high`.
