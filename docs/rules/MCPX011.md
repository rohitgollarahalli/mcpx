# MCPX011 oversized-description

**Severity:** low

## What it flags

A top-level tool `description` longer than 4,000 Unicode code points. Exactly
4,000 code points are allowed; 4,001 trigger the finding. Server
`instructions` and the descriptions of a tool's parameters are not measured
by this rule.

Every top-level key equal to `description` case-insensitively is inspected.
When duplicate JSON keys are present, each occurrence is considered, so a later
short, null or wrongly typed value cannot hide an earlier oversized string.

## Why it matters

Long text is easy to skim past, which makes it a good place to hide harmful instructions.

## Example

`examples/rules/MCPX011.json` starts a small practice server, `examples/rules/server`, with one tool whose description is 4,500 characters long.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX011.json
```

The relevant part of the output:

```text
     LOW      oversized-description  get_report › description
              Description is 4500 characters long (typical tools use under 1,000)
```

## False positives

A complex tool may need a long, honest description.

## How to fix or suppress

Read the full description once. Ask the server's author to shorten it if much of it is not needed.

There is no option to ignore a single finding. A `low` finding does not fail the run with the default `--fail-on high`.
