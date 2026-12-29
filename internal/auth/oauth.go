package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/redact"
)

// OAuthValidator validates signed JWT access tokens (RSA, ECDSA, or Ed25519) for an MCP resource server.
//
// Per the MCP authorization spec it enforces two things a confused-deputy /
// token-passthrough attacker cannot satisfy: a valid signature from the
// configured authorization server (verified against its JWKS), and RFC 8707
// audience binding — the token's aud claim MUST contain this gateway's resource
// identifier. Tokens are validated, never forwarded upstream.
type OAuthValidator struct {
	cfg    config.OAuthConfig
	client *http.Client
	algs   []string // accepted JWS algorithms (config.SupportedJWTAlgorithms by default)

	mu   sync.RWMutex
	keys map[string]verificationKey

	// fetchSem (capacity 1) serializes JWKS fetches (single flight); a waiter
	// gives up when its context ends. lastFetch and lastErr, guarded by
	// holding it, are the time and result of the latest attempt,
	// successful or not, so a failing endpoint is asked at most once per
	// jwksMinInterval however many requests arrive.
	fetchSem  chan struct{}
	lastFetch time.Time
	lastErr   error
}

const (
	// jwksMinInterval is the least time between two fetches of the JWKS.
	jwksMinInterval = 10 * time.Second
	// maxJWKSBytes bounds the JWKS body that is read.
	maxJWKSBytes = 1 << 20
)

// NewOAuthValidator builds a validator. JWKS keys are fetched lazily on first
// use and refreshed when an unknown key id is seen (key rotation).
func NewOAuthValidator(cfg config.OAuthConfig) *OAuthValidator {
	algs := cfg.Algorithms
	if len(algs) == 0 {
		algs = config.SupportedJWTAlgorithms
	}
	return &OAuthValidator{
		cfg:      cfg,
		client:   &http.Client{Timeout: 5 * time.Second},
		algs:     algs,
		keys:     make(map[string]verificationKey),
		fetchSem: make(chan struct{}, 1),
	}
}

// Validate verifies a bearer token's signature, expiry, issuer (if configured),
// and audience. On success it returns the client identity read from the
// identityClaim ("" when the claim is absent or not a string).
func (v *OAuthValidator) Validate(tokenStr, identityClaim string) (string, error) {
	return v.ValidateContext(context.Background(), tokenStr, identityClaim)
}

// ValidateContext is Validate whose wait for a JWKS fetch that another request
// is running ends with ctx.
func (v *OAuthValidator) ValidateContext(ctx context.Context, tokenStr, identityClaim string) (string, error) {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(v.algs),     // never HMAC or "none"
		jwt.WithAudience(v.cfg.Resource), // RFC 8707 audience binding
		jwt.WithExpirationRequired(),
	}
	if v.cfg.Issuer != "" {
		opts = append(opts, jwt.WithIssuer(v.cfg.Issuer))
	}
	tok, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) { return v.keyfunc(ctx, t) }, opts...)
	if err != nil {
		return "", err
	}
	if identityClaim == "" {
		identityClaim = "sub"
	}
	if claims, ok := tok.Claims.(jwt.MapClaims); ok {
		if id, ok := claims[identityClaim].(string); ok {
			return id, nil
		}
	}
	return "", nil
}

// keyfunc resolves the verification key by kid and refuses it unless the
// token's algorithm is one that key is bound to.
func (v *OAuthValidator) keyfunc(ctx context.Context, token *jwt.Token) (any, error) {
	kid, _ := token.Header["kid"].(string)
	vk, ok := v.lookup(kid)
	if !ok {
		if err := v.refresh(ctx); err != nil {
			return nil, fmt.Errorf("fetching JWKS: %w", err)
		}
		if vk, ok = v.lookup(kid); !ok {
			return nil, fmt.Errorf("no matching key for kid %q", kid)
		}
	}
	if alg := token.Method.Alg(); !vk.allows(alg) {
		return nil, fmt.Errorf("algorithm %s is not valid for key %q", alg, kid)
	}
	return vk.key, nil
}

func (v *OAuthValidator) lookup(kid string) (verificationKey, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	vk, ok := v.keys[kid]
	return vk, ok
}

// refresh fetches and parses the JWKS. Fetches are serialized and at least
// jwksMinInterval apart, whether the last one worked or not: a request that
// arrives sooner waits for the fetch in progress and then shares its result
// (the error, if it failed). That keeps tokens with unknown key ids, or a
// JWKS endpoint that is down, from making the gateway fetch once per request.
func (v *OAuthValidator) refresh(ctx context.Context) error {
	select {
	case v.fetchSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err() // not a fetch result: not remembered
	}
	defer func() { <-v.fetchSem }()
	if !v.lastFetch.IsZero() && time.Since(v.lastFetch) < jwksMinInterval {
		return v.lastErr
	}
	err := v.fetch()
	v.lastFetch, v.lastErr = time.Now(), err
	return err
}

func (v *OAuthValidator) fetch() error {
	resp, err := v.client.Get(v.cfg.JWKSURI)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned %d", resp.StatusCode)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return err
	}
	// Unusable keys (unsupported type or curve, encryption keys, malformed
	// or off-curve points) are skipped so one bad entry cannot take down
	// verification for the rest of the set.
	keys := make(map[string]verificationKey)
	for _, k := range set.Keys {
		vk, err := parseJWK(k)
		if err != nil {
			continue
		}
		keys[k.Kid] = vk
	}
	if len(keys) == 0 {
		return fmt.Errorf("JWKS contained no usable signing keys (key types: %s)", keyTypes(set.Keys))
	}
	v.mu.Lock()
	v.keys = keys
	v.mu.Unlock()
	return nil
}

// challenge builds the WWW-Authenticate value advertising RFC 9728 metadata
// discovery on a 401 response.
func challenge(resource string) string {
	metadataURL, err := ProtectedResourceMetadataURL(resource)
	if err != nil {
		// Omit the discovery URL if the configured resource is invalid.
		// The caller still returns 401 for missing or invalid credentials.
		return "Bearer"
	}
	return fmt.Sprintf(`Bearer resource_metadata="%s"`, metadataURL.String())
}

// MetadataPath is the well-known location of the Protected Resource Metadata
// document (RFC 9728).
const MetadataPath = "/.well-known/oauth-protected-resource"

// ProtectedResourceMetadataURL derives the RFC 9728 discovery URL from
// a resource identifier already validated by config.Config.Validate.
func ProtectedResourceMetadataURL(resource string) (*url.URL, error) {
	u, err := url.Parse(resource)
	if err != nil {
		return nil, fmt.Errorf("parsing OAuth resource URL: %s", redact.ParseError(err))
	}
	escapedPath := u.EscapedPath()
	if u.Path == "/" && escapedPath == "/" {
		u.Path = ""
		escapedPath = ""
	}

	u.Path = MetadataPath + u.Path
	u.RawPath = MetadataPath + escapedPath
	return u, nil
}

// ProtectedResourceMetadataHandler serves the RFC 9728 Protected Resource
// Metadata document so clients can discover which authorization servers issue
// tokens for this gateway.
func ProtectedResourceMetadataHandler(cfg config.OAuthConfig) http.HandlerFunc {
	doc := map[string]any{"resource": cfg.Resource}
	if len(cfg.AuthorizationServers) > 0 {
		doc["authorization_servers"] = cfg.AuthorizationServers
	}
	body, _ := json.Marshal(doc)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}
}
