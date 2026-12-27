# MCPX007 directive-language

**Severity:** medium

## What it flags

Orders to the AI model in a server's `instructions` or in its tool definitions. Two kinds of wording are matched:

- "you", "the assistant", "the model", "the AI" or "the agent", then "must", "shall", "need to" or "are required to", then an action such as "call", "read" or "send"
- "before using this tool" (or "calling", "invoking"), followed closely by "must", "always", "first" or "need"

The gateway can also check `tools/call` replies for these orders (`inspection.tool_results`).

## Why it matters

A description should say what a tool does. Orders in it can steer the model to take steps you did not ask for.

## Example

`examples/rules/MCPX007.json` starts a small practice server, `examples/rules/server`, with one tool whose description gives the model an order.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX007.json
```

The relevant part of the output:

```text
     MEDIUM   directive-language  get_record › description
              Imperative order to the model
              “Get a record. You must first call list_records.”
```

## False positives

Many harmless tools explain how to use them this way. "You need to pass a city name." is flagged.

A passing result is not proof of safety. An order without these words, such as "Always call list_records first.", is not flagged.

## How to fix or suppress

Read the text and decide whether the order is part of the tool's job. If it is not, remove the server or ask its author to reword the description.

There is no option to ignore a single finding. A `medium` finding does not fail the run with the default `--fail-on high`.