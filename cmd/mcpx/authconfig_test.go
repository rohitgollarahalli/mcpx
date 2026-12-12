package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

func TestAuthConfigRequiresIdentityWithClientOverridesOrExplicitClaim(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Config
		want bool
	}{
		{"nothing set", config.Config{Auth: &config.AuthConfig{Type: "oauth"}}, false},
		{"client overrides", config.Config{Auth: &config.AuthConfig{Type: "oauth"}, Clients: map[string]config.ClientConfig{"alice": {}}}, true},
		{"explicit claim", config.Config{Auth: &config.AuthConfig{Type: "oauth", IdentityClaim: "email"}}, true},
		{"both", config.Config{Auth: &config.AuthConfig{Type: "oauth", IdentityClaim: "sub"}, Clients: map[string]config.ClientConfig{"a": {}}}, true},
	}
	for _, c := range cases {
		if got := authConfig(&c.cfg).RequireIdentity; got != c.want {
			t.Errorf("%s: RequireIdentity = %v, want %v", c.name, got, c.want)
		}
	}
}

// The handler main builds applies it: an oauth token with no `sub` is refused
// when `clients:` overrides exist, and served when none do.
func TestHandlerRefusesIdentitylessTokenWithClientOverrides(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())}}})
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(jwks) }))
	t.Cleanup(idp.Close)
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(be.Close)
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"aud": "https://gw/mcp", "exp": time.Now().Add(time.Hour).Unix()})
	tok.Header["kid"] = "k"
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, withClients := range []bool{true, false} {
		cfg := &config.Config{
			Listen:  "127.0.0.1:8080",
			Servers: []config.ServerConfig{{Name: "s", URL: be.URL, Transport: "http"}},
			Auth:    &config.AuthConfig{Enabled: true, Type: "oauth", OAuth: &config.OAuthConfig{Resource: "https://gw/mcp", JWKSURI: idp.URL}},
		}
		if withClients {
			cfg.Clients = map[string]config.ClientConfig{"alice": {}}
		}
		logPath := filepath.Join(t.TempDir(), "audit.log")
		cfg.Audit = &config.AuditConfig{Enabled: true, Output: "file", Path: logPath}
		h, al := buildHandler(cfg, metrics.New(), integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), nil)
		t.Cleanup(func() { al.Close() })
		req := httptest.NewRequest(http.MethodPost, "/mcp/s/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Authorization", "Bearer "+signed)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if want := map[bool]int{true: 401, false: 200}[withClients]; rec.Code != want {
			t.Errorf("clients overrides=%v: status %d, want %d: %s", withClients, rec.Code, want, rec.Body.String())
		}
		al.Close()
		log, _ := os.ReadFile(logPath)
		if has := strings.Contains(string(log), "token has no usable identity claim"); has != withClients {
			t.Errorf("clients overrides=%v: audit entry for the refusal present=%v:\n%s", withClients, has, log)
		}
	}
}
