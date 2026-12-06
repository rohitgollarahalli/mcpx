# Troubleshooting

This page documents common errors you may encounter when using mcpx, along with their causes and solutions.

## Startup Errors

### Invalid Secret Reference

**Error:** `invalid secret reference ${MCPX_AUTH_TOKEN} (use ${env:NAME} or ${file:PATH})`

**Cause:** You're using an invalid syntax for referencing secrets in your configuration. The correct format requires either `${env:NAME}` for environment variables or `${file:PATH}` for file-based secrets.

**Fix:** Update your configuration to use the correct secret reference syntax:

```yaml
auth:
  type: static
  secret: ${env:MCPX_AUTH_TOKEN}  # Correct syntax
```

### Plain HTTP Spec URL Refusal

**Error:** `refusing to fetch spec ... over plain http`

**Cause:** mcpx refuses to fetch OpenAPI specifications over unencrypted HTTP connections for security reasons.

**Fix:** Use HTTPS URLs for your OpenAPI specifications:

```yaml
servers:
  - url: https://api.example.com/openapi.json  # Use HTTPS
```

### Invalid Configuration

**Error:** `invalid configuration: ...`

**Cause:** Your configuration file contains syntax errors or invalid values.

**Fix:** Check your configuration against the schema in the [Configuration](configuration.md) documentation. Validate your YAML syntax and ensure all required fields are present.

### Config Reload Rejected

**Error:** `config reload rejected: ...`

**Cause:** When attempting to reload the configuration, mcpx detected an invalid configuration and kept the old one.

**Fix:** Fix the errors in your new configuration before attempting to reload. Check the logs for specific validation errors.

### Invalid Rate Limit Configuration

**Error:** `invalid rate limit configuration: ...`

**Cause:** Your rate limiting configuration contains invalid values.

**Fix:** Ensure your rate limit values are positive integers:

```yaml
rateLimits:
  global:
    rps: 100  # Requests per second
    burst: 200  # Burst size
```

## Request Errors

### 403 Forbidden

**Error:** `403 Forbidden: ...`

**Cause:** Your request was denied based on the configured policies. This could be due to IP restrictions, authentication failures, or tool-specific deny rules.

**Fix:** Check your policy configuration and ensure you're properly authenticated. Verify your IP is allowed if using IP-based policies.

### 400 Bad Request

**Error:** `400 Bad Request: ...`

**Cause:** Your request was malformed or contained invalid parameters.

**Fix:** Check your request parameters against the tool's specification. Ensure all required parameters are provided and in the correct format.

### 413 Payload Too Large

**Error:** `413 Payload Too Large`

**Cause:** Your request exceeded the configured size limit.

**Fix:** Reduce the size of your request payload or increase the allowed size in your configuration:

```yaml
limits:
  requestSize: 10485760  # 10MB in bytes
```

### Tool Not Found

**Error:** `tool not found: ...`

**Cause:** The requested tool is not available in the configured MCP server.

**Fix:** Check your server configuration and ensure the tool is properly defined and available.

### Invalid Tool Arguments

**Error:** `invalid tool arguments: ...`

**Cause:** The arguments you provided to the tool are invalid according to the tool's schema or argument rules.

**Fix:** Validate your arguments against the tool's schema. Check for required arguments and correct data types.

### Circuit Breaker Open

**Error:** `circuit breaker open for ...`

**Cause:** The circuit breaker for the requested server is open due to too many consecutive failures.

**Fix:** Wait for the circuit breaker to reset or check the server's availability. You may need to investigate the server for issues.

### Connection Timeout

**Error:** `connection timeout: ...`

**Cause:** mcpx could not establish a connection to the upstream server within the configured timeout period.

**Fix:** Check the network connectivity to the upstream server. Increase the timeout value if needed:

```yaml
timeouts:
  connect: 30s  # Connection timeout
```

### TLS Handshake Failed

**Error:** `tls handshake failed: ...`

**Cause:** There was an error during the TLS handshake with the upstream server.

**Fix:** Verify the server's TLS certificate is valid and trusted. Check if the server supports the TLS version configured in mcpx.
