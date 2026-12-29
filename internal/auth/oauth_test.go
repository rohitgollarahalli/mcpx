package auth_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/rohitgollarahalli/mcpx/internal/auth"
	"github.com/rohitgollarahalli/mcpx/internal/config"
)

const (
	testKID      = "test-key"
	testResource = "https://gateway.example.com/mcp"
	testIssuer   = "https://auth.example.com"
)

// jwksServer generates an RSA key and serves its public half as a JWKS.
func jwksServer(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	doc, _ := json.Marshal(map[string]any{
		"keys": []map[string]string{
			{"kty": "RSA", "kid": testKID, "alg": "RS256", "use": "sig", "n": n, "e": e},
		},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(doc)
	}))
	t.Cleanup(srv.Close)
	return priv, srv.URL
}

func signToken(t *testing.T, priv *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = testKID
	s, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return s
}

func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"aud": testResource,
		"iss": testIssuer,
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}
}

func newValidator(jwksURI string) *auth.OAuthValidator {
	return auth.NewOAuthValidator(config.OAuthConfig{
		Resource: testResource,
		JWKSURI:  jwksURI,
		Issuer:   testIssuer,
	})
}

func TestOAuth_ValidToken(t *testing.T) {
	priv, jwks := jwksServer(t)
	v := newValidator(jwks)
	if _, err := v.Validate(signToken(t, priv, validClaims()), ""); err != nil {
		t.Fatalf("expected valid token to pass, got %v", err)
	}
}

func TestOAuth_IdentityFromClaims(t *testing.T) {
	priv, jwks := jwksServer(t)
	v := newValidator(jwks)

	c := validClaims()
	c["sub"] = "user-42"
	c["client_name"] = "svc-batch"

	// Default claim is sub.
	id, err := v.Validate(signToken(t, priv, c), "")
	if err != nil || id != "user-42" {
		t.Fatalf("default claim: id = %q, err %v; want user-42", id, err)
	}
	// Custom identity claim.
	id, err = v.Validate(signToken(t, priv, c), "client_name")
	if err != nil || id != "svc-batch" {
		t.Fatalf("custom claim: id = %q, err %v; want svc-batch", id, err)
	}
	// Missing claim yields empty identity but no error.
	noSub := validClaims()
	id, err = v.Validate(signToken(t, priv, noSub), "")
	if err != nil || id != "" {
		t.Fatalf("missing claim: id = %q, err %v; want empty", id, err)
	}
}

func TestOAuth_MiddlewarePutsIdentityInContext(t *testing.T) {
	priv, jwks := jwksServer(t)
	cfg := config.AuthConfig{
		Enabled: true, Type: "oauth",
		OAuth: &config.OAuthConfig{Resource: testResource, JWKSURI: jwks, Issuer: testIssuer},
	}
	var got string
	h := auth.Middleware(cfg)(clientCapture(&got))

	c := validClaims()
	c["sub"] = "user-42"
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer "+signToken(t, priv, c))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || got != "user-42" {
		t.Fatalf("status = %d, client = %q; want 200, user-42", rec.Code, got)
	}
}

func TestOAuth_WrongAudienceRejected(t *testing.T) {
	priv, jwks := jwksServer(t)
	v := newValidator(jwks)
	c := validClaims()
	c["aud"] = "https://some-other-resource.example.com"
	if _, err := v.Validate(signToken(t, priv, c), ""); err == nil {
		t.Fatal("expected token with wrong audience to be rejected (RFC 8707)")
	}
}

func TestOAuth_ExpiredRejected(t *testing.T) {
	priv, jwks := jwksServer(t)
	v := newValidator(jwks)
	c := validClaims()
	c["exp"] = time.Now().Add(-time.Hour).Unix()
	if _, err := v.Validate(signToken(t, priv, c), ""); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
}

func TestOAuth_WrongIssuerRejected(t *testing.T) {
	priv, jwks := jwksServer(t)
	v := newValidator(jwks)
	c := validClaims()
	c["iss"] = "https://evil-issuer.example.com"
	if _, err := v.Validate(signToken(t, priv, c), ""); err == nil {
		t.Fatal("expected token with wrong issuer to be rejected")
	}
}

func TestOAuth_BadSignatureRejected(t *testing.T) {
	_, jwks := jwksServer(t)
	v := newValidator(jwks)
	// Sign with a different key than the one published in the JWKS.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := v.Validate(signToken(t, other, validClaims()), ""); err == nil {
		t.Fatal("expected token signed by an unknown key to be rejected")
	}
}

func TestOAuth_MiddlewareMissingTokenChallenges(t *testing.T) {
	_, jwks := jwksServer(t)
	cfg := config.AuthConfig{
		Enabled: true, Type: "oauth",
		OAuth: &config.OAuthConfig{Resource: testResource, JWKSURI: jwks},
	}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	const want = `Bearer resource_metadata="https://gateway.example.com/.well-known/oauth-protected-resource/mcp"`
	if got := rec.Header().Get("WWW-Authenticate"); got != want {
		t.Errorf("WWW-Authenticate = %q, want %q", got, want)
	}
}

func TestOAuth_MiddlewareResourceParseErrorStillRejectsMissingToken(t *testing.T) {
	h := auth.Middleware(config.AuthConfig{
		Enabled: true,
		Type:    "oauth",
		OAuth:   &config.OAuthConfig{Resource: "https://gateway.example.com/%ZZ"},
	})(okHandler())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want Bearer", got)
	}
}

func TestOAuth_MiddlewareValidTokenPasses(t *testing.T) {
	priv, jwks := jwksServer(t)
	cfg := config.AuthConfig{
		Enabled: true, Type: "oauth",
		OAuth: &config.OAuthConfig{Resource: testResource, JWKSURI: jwks, Issuer: testIssuer},
	}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer "+signToken(t, priv, validClaims()))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid token, got %d", rec.Code)
	}
}

func TestProtectedResourceMetadata(t *testing.T) {
	h := auth.ProtectedResourceMetadataHandler(config.OAuthConfig{
		Resource:             testResource,
		AuthorizationServers: []string{testIssuer},
	})
	req := httptest.NewRequest(http.MethodGet, auth.MetadataPath, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	if doc["resource"] != testResource {
		t.Errorf("resource = %v, want %v", doc["resource"], testResource)
	}
	if _, ok := doc["authorization_servers"]; !ok {
		t.Error("expected authorization_servers in metadata")
	}
}

// With RequireIdentity a valid token whose identity claim is missing, empty or
// not a string is refused with 401; a token with the claim passes, and without
// the setting the old behaviour (served as the unnamed client) stays.
func TestOAuth_RequireIdentity(t *testing.T) {
	priv, jwks := jwksServer(t)
	serve := func(require bool, claims jwt.MapClaims, claim string) (int, string) {
		cfg := config.AuthConfig{
			Enabled: true, Type: "oauth", IdentityClaim: claim, RequireIdentity: require,
			OAuth: &config.OAuthConfig{Resource: testResource, JWKSURI: jwks, Issuer: testIssuer},
		}
		var got string
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Header.Set("Authorization", "Bearer "+signToken(t, priv, claims))
		rec := httptest.NewRecorder()
		auth.Middleware(cfg)(clientCapture(&got)).ServeHTTP(rec, req)
		return rec.Code, got
	}
	with := func(k string, v any) jwt.MapClaims { c := validClaims(); c[k] = v; return c }
	shapes := []struct {
		name   string
		claims jwt.MapClaims
		claim  string
		want   int
		client string
	}{
		{"sub present", with("sub", "alice"), "", 200, "alice"},
		{"sub missing", validClaims(), "", 401, ""},
		{"sub empty", with("sub", ""), "", 401, ""},
		{"sub number", with("sub", 42), "", 401, ""},
		{"sub object", with("sub", map[string]any{"a": 1}), "", 401, ""},
		{"sub null", with("sub", nil), "", 401, ""},
		{"custom claim present", with("email", "a@x"), "email", 200, "a@x"},
		{"custom claim missing, sub present", with("sub", "alice"), "email", 401, ""},
		{"custom claim not a string", with("email", []string{"a"}), "email", 401, ""},
	}
	for _, s := range shapes {
		if code, client := serve(true, s.claims, s.claim); code != s.want || client != s.client {
			t.Errorf("RequireIdentity %s: %d client %q, want %d %q", s.name, code, client, s.want, s.client)
		}
	}
	for _, s := range shapes { // without it nothing changes: a token without an identity is the unnamed client
		want, client := 200, s.client
		if code, got := serve(false, s.claims, s.claim); code != want || got != client {
			t.Errorf("default %s: %d client %q, want %d %q", s.name, code, got, want, client)
		}
	}
}

// A valid token that names no client is refused, reported to the failure hook
// with its reason, and does not count toward the lockout.
func TestOAuth_NoIdentityIsReportedNotCounted(t *testing.T) {
	priv, jwks := jwksServer(t)
	var events []auth.FailureEvent
	cfg := config.AuthConfig{Enabled: true, Type: "oauth", RequireIdentity: true, MaxFailedAttemptsPerMinute: 3,
		OAuth: &config.OAuthConfig{Resource: testResource, JWKSURI: jwks, Issuer: testIssuer}}
	h := auth.Middleware(cfg, auth.WithFailureHook(func(e auth.FailureEvent) { events = append(events, e) }))(okHandler())
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.RemoteAddr = "7.7.7.7:1"
		req.Header.Set("Authorization", "Bearer "+signToken(t, priv, validClaims()))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("identity-less token %d = %d, want 401 (never 429: it is not a wrong credential)", i, rec.Code)
		}
	}
	if len(events) != 10 || events[0].Reason == "" || events[0].Blocked {
		t.Errorf("%d events, first %+v", len(events), events[0])
	}
}
