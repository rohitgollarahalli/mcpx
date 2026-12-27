# MCPX015 insecure-transport

**Severity:** medium, or high when the server's entry sets `headers`

## What it flags

A remote server `url` in your config that uses `http://` instead of `https://`. In an mcpx config, an `openapi.spec` address that uses `http://` is also flagged, always as `medium`.

Addresses on your own computer (`localhost`, `127.x.x.x`, `::1`) are not flagged. Other machines on your local network are.

The rule reads only these address settings. An `http://` address passed to a program as a command argument is not checked.

## Why it matters

Over plain `http`, anyone on the network path can read or change what is sent. Headers often carry passwords or tokens, which is why the severity goes up.

## Example

`examples/rules/MCPX015.json` has two servers, one with a header. The addresses end in `.invalid`, which never exists, so both fail to connect. That is expected: this rule only reads the config.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX015.json
```

The relevant part of the output:

```text
     MEDIUM   insecure-transport  config.url
              Tool calls and results to tools.example.invalid travel over plain http

     HIGH     insecure-transport  config.url
              Credentials in "headers" are sent over plain http to api.example.invalid
```

## False positives

Any header raises the severity to `high`, even one that holds no secret.

An `http` address that only travels inside a private setup, such as `host.docker.internal`, is still flagged.

## How to fix or suppress

Use an `https://` address. If the server does not offer one, do not send it credentials over a network you do not control.

There is no option to ignore a single finding. With the default `--fail-on high`, the `medium` form does not fail the run and the `high` form does.