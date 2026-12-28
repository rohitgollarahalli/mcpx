# MCPX019 codex-full-access

## What it flags

Codex configuration combining `approval_policy = "never"` with `sandbox_mode = "danger-full-access"`.

## Why it matters

This combination disables approval prompts while granting unrestricted filesystem and network access.

## Example

```toml
approval_policy = "never"
sandbox_mode = "danger-full-access"
```

## False positives

Some isolated environments may intentionally use this combination for unattended automation.

## How to fix or suppress

Use an approval policy that requires review and a restrictive sandbox mode appropriate to the task.
