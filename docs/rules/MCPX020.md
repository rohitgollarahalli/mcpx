# MCPX017 unrestricted-bash

## What it flags

Claude Code `permissions.allow` entries containing bare `Bash` or `Bash(*)`.

## Why it matters

These broad rules allow shell commands without command-level restrictions, increasing the impact of unsafe instructions or compromised context.

## Example

```json
{
  "permissions": {
    "allow": ["Bash"]
  }
}
```

## False positives

A deliberately isolated development environment may intentionally allow unrestricted shell access.

## How to fix or suppress

Remove broad Bash permissions. Allow only the specific commands the workflow requires.
