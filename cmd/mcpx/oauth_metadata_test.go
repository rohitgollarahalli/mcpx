package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func TestOAuthMetadataCompatibility(t *testing.T) {
	const (
		rootPath = "/.well-known/oauth-protected-resource"
		issuer   = "https://auth.example.com"
	)

	tests := []struct {
		name         string
		resourcePath string
		metadataPath string
	}{
		{
			name:         "no path",
			resourcePath: "",
			metadataPath: rootPath,
		},
		{
			name:         "root slash",
			resourcePath: "/",
			metadataPath: rootPath,
		},
		{
			name:         "mcp path",
			resourcePath: "/mcp",
			metadataPath: rootPath + "/mcp",
		},
		{
			name:         "nested path",
			resourcePath: "/team/tools",
			metadataPath: rootPath + "/team/tools",
		},
		{
			name:         "trailing slash",
			resourcePath: "/team/tools/",
			metadataPath: rootPath + "/team/tools/",
		},
		{
			name:         "escaped space",
			resourcePath: "/team%20tools",
			metadataPath: rootPath + "/team%20tools",
		},
		{
			name:         "escaped slash",
			resourcePath: "/team%2Ftools",
			metadataPath: rootPath + "/team%2Ftools",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resource := "https://localhost" + tc.resourcePath
			h, _ := testHandler(t, &config.Config{
				Listen: "127.0.0.1:8080",
				Auth: &config.AuthConfig{
					Enabled: true,
					Type:    "oauth",
					OAuth: &config.OAuthConfig{
						Resource:             resource,
						AuthorizationServers: []string{issuer},
					},
				},
				Ops: &config.OpsConfig{RequireAuth: true},
			})

			challenge := get(h, "/mcp/demo", "localhost", nil)
			if challenge.Code != http.StatusUnauthorized {
				t.Fatalf("protected endpoint status = %d, want 401",
					challenge.Code)
			}

			header := challenge.Header().Get("WWW-Authenticate")
			value, ok := strings.CutPrefix(header, "Bearer resource_metadata=")
			if !ok {
				t.Fatalf("missing metadata challenge: %q", header)
			}
			metadataURL, err := strconv.Unquote(value)
			if err != nil {
				t.Fatalf("decode metadata URL from %q: %v", header, err)
			}
			wantURL := "https://localhost" + tc.metadataPath
			if metadataURL != wantURL {
				t.Errorf("metadata URL = %q, want %q", metadataURL, wantURL)
			}

			// Follow the URL from the challenge for every resource configuration.
			paths := []string{metadataURL}
			if tc.metadataPath != rootPath {
				// The root endpoint must also remain available for existing clients.
				paths = append(paths, rootPath)
			}

			for _, path := range paths {
				t.Run(path, func(t *testing.T) {
					response := get(h, path, "localhost", nil)
					if response.Code != http.StatusOK {
						t.Fatalf("metadata status = %d, want 200; body: %s",
							response.Code, response.Body.String())
					}

					if got := response.Header().Get("Content-Type"); got != "application/json" {
						t.Errorf("Content-Type = %q, want application/json", got)
					}

					var doc struct {
						Resource             string   `json:"resource"`
						AuthorizationServers []string `json:"authorization_servers"`
					}
					if err := json.Unmarshal(response.Body.Bytes(), &doc); err != nil {
						t.Fatalf("decode metadata: %v", err)
					}
					if doc.Resource != resource {
						t.Errorf("resource = %q, want %q", doc.Resource, resource)
					}
					if len(doc.AuthorizationServers) != 1 || doc.AuthorizationServers[0] != issuer {
						t.Errorf("authorization_servers = %v, want [%s]", doc.AuthorizationServers, issuer)
					}
				})
			}
		})
	}
}

func TestOAuthMetadataRouteMatchesOnlyConfiguredPath(t *testing.T) {
	const rootPath = "/.well-known/oauth-protected-resource"
	for _, resourcePath := range []string{"", "/mcp", "/mcp/", "/team/tools", "/team%2Ftools"} {
		t.Run("resource="+resourcePath, func(t *testing.T) {
			h, _ := testHandler(t, &config.Config{
				Listen: "127.0.0.1:8080",
				Auth: &config.AuthConfig{
					Enabled: true,
					Type:    "oauth",
					OAuth: &config.OAuthConfig{
						Resource: "https://localhost" + resourcePath,
					},
				},
			})

			basePath := rootPath + strings.TrimSuffix(resourcePath, "/")
			paths := []string{
				rootPath + "/other",
				basePath + "/child",
				basePath + "-other",
			}
			if resourcePath == "/team%2Ftools" {
				// An encoded slash is part of one segment, not a subtree.
				paths = append(paths, rootPath+"/team/tools")
			}
			for _, path := range paths {
				t.Run(path, func(t *testing.T) {
					for _, method := range []string{http.MethodGet, http.MethodOptions} {
						t.Run(method, func(t *testing.T) {
							r := httptest.NewRequest(method, path, nil)
							r.Host = "localhost"
							r.Header.Set("Origin", "https://app.example.com")
							if method == http.MethodOptions {
								r.Header.Set("Access-Control-Request-Method", "GET")
							}
							w := httptest.NewRecorder()
							h.ServeHTTP(w, r)
							if w.Code != http.StatusNotFound {
								t.Errorf("status = %d, want 404; body: %s", w.Code, w.Body.String())
							}
						})
					}
				})
			}
		})
	}
}
