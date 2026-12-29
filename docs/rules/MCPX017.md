# MCPX017 invalid-input-schema-root

**Severity:** low

## What it flags

A tool's root `inputSchema` contains a non-null `anyOf` or `oneOf`, but its
root `type` does not declare `object`. The scanner checks the exact JSON Schema
keys `inputSchema`, `anyOf`, `oneOf` and `type`.

Both `"type": "object"` and the single-entry type array `"type": ["object"]`
satisfy the root-type requirement. A mixed type array that also allows other
JSON types does not establish an object-only root. A null
`anyOf` or `oneOf` is treated as absent. Composition nested below the root is
not checked by this rule.

## Why it matters

MCP tool input schemas are expected to describe an object at the root. A root
composition without that declaration can be rejected by clients that validate
the MCP schema shape.

## Example

`examples/rules/MCPX017.json` starts a harmless sample tool whose root schema
uses `anyOf` without a root object type.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX017.json
```

The finding location identifies `inputSchema.anyOf`.

## False positives

The single-entry type array `"type": ["object"]` is accepted. A mixed array
such as `"type": ["string", "object"]` still permits a non-object root and is
reported. Nested `anyOf`/`oneOf`, root
`allOf`, and null combinators do not trigger this rule.

## How to fix or suppress

Declare `"type": "object"` or use the single-entry type array
`"type": ["object"]`. Keep valid composition constraints alongside that root
declaration. There is no per-finding suppression option.
