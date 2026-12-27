# MCPX010 hidden-padding

**Severity:** medium

## What it flags

A long run of blank space in a server's `instructions` or in its tool definitions:

- 40 or more spaces or tabs in a row (non-breaking spaces count too), or
- 12 or more line breaks in a row

## Why it matters

Some apps show only the start of a description in the approval window. Blank space can push the rest out of view, while the model still reads all of it.

## Example

`examples/rules/MCPX010.json` starts a small practice server, `examples/rules/server`, with one tool whose description has 60 spaces before its last sentence.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX010.json
```

The relevant part of the output:

```text
     MEDIUM   hidden-padding  get_file › description
              Long whitespace run can push the rest of the text out of view
              “…This text is pushed out of view.”
```

## False positives

Text laid out with spaces, such as a table or an indented example, is flagged if a run is long enough.

## How to fix or suppress

Read the whole description, including what comes after the blank space. Remove the server, or ask its author to remove the padding.

There is no option to ignore a single finding. A `medium` finding does not fail the run with the default `--fail-on high`.