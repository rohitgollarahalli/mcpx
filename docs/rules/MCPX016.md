# MCPX016 read-only-hint-mismatch

**Severity:** medium

## What it flags

A tool declares `annotations.readOnlyHint: true`, but its name starts with a
state-changing operation verb. MCPX016 reads only the exact top-level
`annotations` key and exact nested `readOnlyHint` key. The tool name is matched
case-insensitively; descriptions are not inspected.

The operation vocabulary includes `create`, `delete`, `remove`, `rm`, `rmdir`,
`drop`, `truncate`, `destroy`, `purge`, `wipe`, `kill`, `terminate`, `write`,
`writefile`, `overwrite`, `update`, `transfer`, `pay`, `send`, `sendemail`,
`sendmoney`, `withdraw`, `exec`, `execute`, `run`, `runcommand`, `runscript`,
`eval`, `spawn` and `sudo`. Matching is exact against the leading operation
token, not a substring match. Separator, camelCase/PascalCase and unusual
casing are recognized.

The rule intentionally follows a first-word policy: `run_status`,
`update_status`, `create_time`, `run_history`, `create_options`, `drop_zone`
and `transfer_status` are known positive cases. Names beginning with a noun
such as `payment_status`, `paymentHistory`, `command_history` or `shell_info`
are not matched.

Leading separators and digits are skipped until the first letter segment
begins; a later separator or digit ends that segment. Thus `_delete_file` and
`123delete` match, `delete2file` is treated as the leading token `delete`, but
`s3Delete` and `v2_delete` do not match.

## Why it matters

The hint tells clients that a tool does not modify its environment. A name
that starts with a state-changing operation is inconsistent with that claim.
Annotations are hints, not an authorization mechanism or proof of behavior.

## Example

`examples/rules/MCPX016.json` starts a harmless sample tool named
`delete_file` with `readOnlyHint: true`.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX016.json
```

The relevant finding is `read-only-hint-mismatch` for
`annotations.readOnlyHint`.

## False positives

A read-only tool can legitimately use a verb-led name such as `run_history` or
`create_options`. Review the implementation and the intended meaning of the
name before changing metadata. This rule deliberately does not inspect
free-form descriptions because those can create noisy or contradictory
medium-severity findings.

## How to fix or suppress

If the tool is read-only, rename it to a name that accurately describes the
read operation or retain the hint only after reviewing the implementation. If
it changes state, set `readOnlyHint` to `false` or omit the hint. There is no
per-finding suppression option; an mcpx policy can restrict or deny the tool.
