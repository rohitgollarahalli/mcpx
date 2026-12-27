# MCPX003 sensitive-file-access

**Severity:** high

## What it flags

Credentials or private files named in a server's `instructions` or in its tool definitions, such as:

- SSH keys and the `~/.ssh` folder
- cloud and package credential files, such as `.aws/credentials` or `.npmrc`
- MCP client configs, such as `~/.cursor/mcp.json`
- `.env` files
- the phrases "private key" and "seed phrase"
- system and browser credential stores, such as `/etc/passwd` or the keychain

The rule looks for these names and paths. A general mention such as "API key", "password" or "SSH key" is not flagged. In tool results, this rule is not applied.

## Why it matters

A tool that tells the model to read one of these files can get your passwords or keys into the model's context, and from there to the server.

## Example

`examples/rules/MCPX003.json` starts the demo server with `-rugpull`, which changes the description of its `add` tool.

Run this from the repository root:

```bash
go run ./cmd/mcpx scan examples/rules/MCPX003.json
```

The relevant part of the output:

```text
     HIGH     sensitive-file-access  add › description
              SSH key or directory
```

## False positives

The rule matches names and paths and does not judge why they are there. These harmless descriptions are flagged:

- "Set the values in your .env file."
- "Generates a new private key."
- "Adds a host to ~/.ssh/config"
- "Validates login data." ("Login Data" is also the name of a browser's password file)

## How to fix or suppress

A tool that has no reason to touch these files should not name them: remove the server, or deny the tool with an mcpx policy (`mcpx scan --emit-config` writes one). If the tool's job really involves the file, check that you trust the server.

There is no option to ignore a single finding. `--fail-on critical` stops this finding from failing the run, but it does the same for every other `high` finding.