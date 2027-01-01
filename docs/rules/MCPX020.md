# MCPX020 unrestricted-bash

## What it flags

Claude Code `permissions.allow` entries matching any of these patterns:

- `Bash`
- `Bash(*)`
- `Bash(*:*)`
- `Bash(**)`
- `*` (global wildcard allowing every tool, including Bash)

The scanner does not flag `Bash(:*)`.

Only `permissions.allow` entries are checked. Matching entries in `deny` or `ask` do not trigger this finding.

## Why it matters

These broad rules allow shell commands without command-level restrictions, increasing the impact of unsafe instructions or compromised context.

## Example

    {
      "permissions": {
        "allow": ["Bash(*)"]
      }
    }

## False positives

A deliberately isolated development environment may intentionally allow unrestricted shell access.

## How to fix or suppress

Remove broad Bash permissions. Allow only the specific commands the workflow requires.
