package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
)

func TestParseJWK_Rejects(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	b64 := base64.RawURLEncoding
	cases := map[string]struct {
		k    jwk
		want string
	}{
		"encryption key":    {jwk{Kty: "OKP", Use: "enc", Crv: "Ed25519", X: b64.EncodeToString(make([]byte, 32))}, "not \"sig\""},
		"symmetric key":     {jwk{Kty: "oct"}, "unsupported key type"},
		"X25519 curve":      {jwk{Kty: "OKP", Crv: "X25519"}, "unsupported OKP curve"},
		"short Ed25519":     {jwk{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(make([]byte, 31))}, "invalid Ed25519"},
		"secp256k1":         {jwk{Kty: "EC", Crv: "secp256k1"}, "unsupported EC curve"},
		"short EC coords":   {jwk{Kty: "EC", Crv: "P-256", X: "AA", Y: "AA"}, "invalid P-256 coordinates"},
		"1024-bit RSA":      {jwk{Kty: "RSA", N: b64.EncodeToString(small.N.Bytes()), E: b64.EncodeToString(big.NewInt(65537).Bytes())}, "at least 2048"},
		"alg/type mismatch": {jwk{Kty: "OKP", Crv: "Ed25519", Alg: "ES256", X: b64.EncodeToString(make([]byte, 32))}, "does not match"},
	}
	for name, c := range cases {
		if _, err := parseJWK(c.k); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want containing %q", name, err, c.want)
		}
	}
}

func TestParseJWK_badExponentAndBase64(t *testing.T) {
	b64 := base64.RawURLEncoding
	n2048 := b64.EncodeToString(new(big.Int).Sub(big.NewInt(1).Lsh(big.NewInt(1), 2048), big.NewInt(1)).Bytes())
	cases := []struct {
		name  string
		k     jwk
		want  string
	}{
		{"valid RSA with e=AQAB", jwk{Kty: "RSA", N: n2048, E: "AQAB"}, ""},
		{"e = base64url(0)", jwk{Kty: "RSA", N: n2048, E: "AA"}, "invalid RSA exponent"},
		{"e = base64url(1)", jwk{Kty: "RSA", N: n2048, E: "AQ"}, "invalid RSA exponent"},
		{"e = base64url(2)", jwk{Kty: "RSA", N: n2048, E: "Ag"}, "invalid RSA exponent"},
		{"e = base64url(2^31)", jwk{Kty: "RSA", N: n2048, E: "gAAAAA"}, "invalid RSA exponent"},
		{"e longer than 8 bytes", jwk{Kty: "RSA", N: n2048, E: "AQAAAAAAAAAA"}, "invalid RSA exponent"},
		{"n with + character", jwk{Kty: "RSA", N: "A+", E: "AQAB"}, "illegal base64 data"},
		{"e with = character", jwk{Kty: "RSA", N: "AQAB", E: "A="}, "illegal base64 data"},
	}
	for _, c := range cases {
		_, err := parseJWK(c.k)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: unexpected error %v", c.name, err)
			}
		} else {
			if err == nil {
				t.Errorf("%s: expected error containing %q, got nil", c.name, c.want)
			} else if !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: error %v does not contain %q", c.name, err, c.want)
			}
		}
	}
}
