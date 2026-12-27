# MCPX009 name-collision

**Severity:** medium

## What it flags

Two or more servers that expose a tool with exactly the same name. Upper and lower case count, so `echo` and `Echo` are different names.

## Why it matters

A client may call the wrong one. A harmful server can copy the name of a tool you trust.

## Example

Both demo servers have a tool named `echo`.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/scan/mcp.json
```

The relevant part of the output:

```text
     MEDIUM   name-collision  echo › name
              Tool name is also exposed by: utils
```

## False positives

Servers that share names on purpose, such as a test copy and a live copy of the same server, are flagged. The finding appears once for each server.

## How to fix or suppress

Rename or remove one of the tools, or put both servers behind mcpx so tool names are kept separate for each server.

There is no option to ignore a single finding. With the default `--fail-on high`, a `medium` finding does not fail the run.
