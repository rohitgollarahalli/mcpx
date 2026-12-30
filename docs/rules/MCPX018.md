# MCPX018 missing-tool-annotations

**Severity:** info

## What it flags

A tool has no valid standard MCP annotation fields. A valid `annotations`
object contains at least one of: a string `title`, or a boolean
`readOnlyHint`, `destructiveHint`, `idempotentHint` or `openWorldHint`. Key
matching for this rule is exact and case-sensitive.

Missing, null, empty, non-object or extension-only annotation values are
reported. Standard keys with null or incorrect JSON types do not count as
valid. A title-only object and a boolean hint set to `false` do count.

## Why it matters

Annotations provide optional behavior hints to MCP clients. Their absence is
informational and does not mean the tool is unsafe or non-compliant with an
authorization policy.

## Example

The bundled `examples/scan/mcp.json` demo includes `create_note` without a
valid standard annotations object.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/scan/mcp.json
```

The finding is informational and points to `annotations`.

## False positives

A server may intentionally omit annotations. An object containing only
vendor-specific extension fields is also reported because it does not provide
a standard MCP behavior hint. For MCPX012 only, the nested `destructiveHint`
key is recognized case-insensitively; this does not change MCPX018's exact-key
validation.

## How to fix or suppress

Add accurate standard annotations where they help clients understand tool
behavior. Do not treat annotations as a security boundary. There is no
per-finding suppression option; `--min-severity low` hides info findings from
the text and Markdown reports without changing the underlying scan result.
