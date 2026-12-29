package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestLoadOAuthResourceValidation(t *testing.T) {
	tests := []struct {
		name, resource, wantErr string
	}{
		{"no path", "https://localhost", ""},
		{"root slash", "https://localhost/", ""},
		{"nested path", "https://localhost/team/mcp", ""},
		{"trailing slash", "https://localhost/mcp/", ""},
		{"escaped space", "https://localhost/team%20tools", ""},
		{"escaped slash", "https://localhost/team%2Ftools", ""},
		{"escaped leading slash", "https://localhost/%2Fmcp", ""},
		{"valid query", "https://localhost/mcp?team=red&version=2", ""},
		{"encoded query characters", "https://localhost/mcp?a=%22b%5Cc%23d", ""},
		{"query apostrophe", "https://localhost/mcp?a='b", ""},
		{"slashes and dots in query", "https://localhost/mcp?next=/a/../b//c", ""},
		{"dots inside segment", "https://localhost/.well-known/tools..json", ""},
		{"encoded hash in path", "https://localhost/mcp%23tools", ""},
		{"userinfo with password", "https://user:pw@gateway.example.com/mcp", "userinfo"},
		{"userinfo without password", "https://user@gateway.example.com/mcp", "userinfo"},
		{"empty userinfo", "https://@gateway.example.com/mcp", "userinfo"},
		{"encoded userinfo", "https://us%65r:p%77@gateway.example.com/mcp", "userinfo"},
		{"fragment", "https://localhost/mcp#tools", "fragment"},
		{"empty fragment", "https://localhost/mcp#", "fragment"},
		{"query quote", `https://localhost/mcp?a="b`, "query"},
		{"query backslash", `https://localhost/mcp?a=\b`, "query"},
		{"invalid query escape", "https://localhost/mcp?a=%ZZ", "percent-encoding"},
		{"leading double slash", "https://localhost//mcp", "consecutive slashes"},
		{"internal double slash", "https://localhost/team//mcp", "consecutive slashes"},
		{"trailing double slash", "https://localhost/mcp//", "consecutive slashes"},
		{"dot segment", "https://localhost/a/./b", "dot segments"},
		{"parent segment", "https://localhost/a/../b", "dot segments"},
		{"trailing dot segment", "https://localhost/mcp/.", "dot segments"},
		{"trailing parent segment", "https://localhost/mcp/..", "dot segments"},
		{"encoded dot segment", "https://localhost/a/%2e/b", "dot segments"},
		{"encoded parent segment", "https://localhost/a/%2E%2e/b", "dot segments"},
		{"partly encoded parent segment", "https://localhost/a/.%2e/b", "dot segments"},
		{"relative resource", "/mcp", "absolute URL with a host"},
		{"missing scheme", "//localhost/mcp", "absolute URL with a host"},
		{"missing host", "https:/mcp", "absolute URL with a host"},
		{"invalid path escape", "https://localhost/%ZZ", "invalid URL"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Single-quoted YAML preserves literal quotes, backslashes and hashes,
			// so rejection must come from validation, not YAML parsing.
			body := fmt.Sprintf(`auth:
  enabled: true
  type: oauth
  oauth:
    resource: '%s'
    jwks_uri: 'https://auth.example.com/jwks'
`, strings.ReplaceAll(tc.resource, "'", "''"))
			cfg, err := loadFromStringErr(body)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected config loading to reject the resource")
				}
				if !strings.Contains(err.Error(), "validating config: auth.oauth.resource:") ||
					!strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want resource validation error containing %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), tc.resource) {
					t.Errorf("validation error repeats the full resource URL: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid resource rejected: %v", err)
			}
			if got := cfg.Auth.OAuth.Resource; got != tc.resource {
				t.Errorf("resource = %q, want unchanged %q", got, tc.resource)
			}
		})
	}
}
