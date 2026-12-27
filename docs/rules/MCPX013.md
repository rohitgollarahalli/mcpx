# MCPX013 unsafe-tool-name

**Severity:** high

## What it flags

A tool name that could confuse an app or a person:

- `/` or `\`, or a name that is just `..`
- control characters, such as a line break
- Latin letters mixed with look-alike Cyrillic or Greek letters in one word, such as a Cyrillic `а` (`U+0430`) in place of the Latin `a`
- fullwidth letters or digits, such as `ａ` (`U+FF41`)

A name written entirely in another script is not flagged.

## Why it matters

An app may treat the name as a file path, and a look-alike letter can make one tool pass for another.

## Example

`examples/rules/MCPX013.json` starts a small practice server, `examples/rules/server`, with one tool named `reports/export`.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX013.json
```

The relevant part of the output:

```text
     HIGH     unsafe-tool-name  reports/export › name
              Tool name contains path separator
              “reports/export”
```

## False positives

Servers that use `/` to group tools, such as `reports/export`, are flagged.

## How to fix or suppress

Ask the server's author to use a plain name. Until then, remove the server or deny the tool with an mcpx policy.

There is no option to ignore a single finding. `--fail-on critical` stops this finding from failing the run, but it does the same for every other `high` finding.