
# MCPX016 approval-bypass

## What it flags

Claude Code user or managed settings that set `permissions.defaultMode` to `bypassPermissions`.

## Why it matters

This mode bypasses permission prompts, reducing the user's opportunity to review potentially risky actions.

## Example

```json
{
  "permissions": {
    "defaultMode": "bypassPermissions"
  }
}
```

## False positives

Some controlled environments intentionally use this mode. Review the execution environment and applicable organizational policy.

## How to fix or suppress

Use a permission mode that requires approval for risky actions. Review the affected settings file before changing it.

The scanner only reads settings and never modifies them.
