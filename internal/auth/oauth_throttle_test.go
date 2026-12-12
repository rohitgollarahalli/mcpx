package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// unsignedRS256 is a well-formed RS256 token with a kid and a bad signature.
func unsignedRS256(kid string) string {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"aud": "r", "exp": time.Now().Add(time.Hour).Unix()})
	tok.Header["kid"] = kid
	signing, _ := tok.SigningString()
	return signing + ".AAAA"
}

func counting(t *testing.T, h http.HandlerFunc) (*OAuthValidator, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return NewOAuthValidator(config.OAuthConfig{Resource: "r", JWKSURI: srv.URL}), &n
}

// While no key is cached, a failing JWKS endpoint is asked once per interval,
// not once per request (sequentially or at once).
func TestJWKS_FailingEndpointIsNotFetchedPerRequest(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"500":            func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) },
		"404":            func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) },
		"not json":       func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) },
		"empty key set":  func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"keys":[]}`)) },
		"only bad keys":  func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"keys":[{"kty":"oct","kid":"a"}]}`)) },
		"slow then fail": func(w http.ResponseWriter, r *http.Request) { time.Sleep(50 * time.Millisecond); w.WriteHeader(502) },
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			v, n := counting(t, h)
			var wg sync.WaitGroup
			for i := 0; i < 30; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := v.Validate(unsignedRS256("k"), ""); err == nil {
						t.Error("unsigned token accepted")
					}
				}()
			}
			wg.Wait()
			for i := 0; i < 30; i++ {
				v.Validate(unsignedRS256("k"), "")
			}
			if got := n.Load(); got != 1 {
				t.Errorf("JWKS fetched %d times for 60 requests, want 1", got)
			}
		})
	}
}

// The cached failure is the same error, and the endpoint is asked again once
// the interval has passed.
func TestJWKS_RetriesAfterInterval(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	v, n := counting(t, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(500)
			return
		}
		w.Write([]byte(`{"keys":[]}`))
	})
	_, e1 := v.Validate(unsignedRS256("k"), "")
	_, e2 := v.Validate(unsignedRS256("k"), "")
	if e1 == nil || e2 == nil || !strings.Contains(e2.Error(), "500") {
		t.Fatalf("errors: %v / %v, want the cached 500", e1, e2)
	}
	v.fetchMu.Lock()
	v.lastFetch = time.Now().Add(-jwksMinInterval - time.Second)
	v.fetchMu.Unlock()
	fail.Store(false)
	_, e3 := v.Validate(unsignedRS256("k"), "")
	if n.Load() != 2 || e3 == nil || strings.Contains(e3.Error(), "500") {
		t.Errorf("fetches=%d err=%v, want a second fetch with a new answer", n.Load(), e3)
	}
}

// With keys cached, an unknown kid does not refetch inside the interval.
func TestJWKS_UnknownKidWithinIntervalDoesNotRefetch(t *testing.T) {
	v, n := counting(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(goodJWKS))
	})
	for i := 0; i < 20; i++ {
		v.Validate(unsignedRS256(fmt.Sprintf("unknown-%d", i)), "")
	}
	if got := n.Load(); got != 1 {
		t.Errorf("fetches = %d, want 1", got)
	}
}

const goodJWKS = `{"keys":[{"kty":"RSA","kid":"a","n":"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw","e":"AQAB"}]}`

// A JWKS body past the size limit is not read to the end, even when the part
// before the limit is a usable key set; one under the limit is accepted.
func TestJWKS_BodyIsSizeLimited(t *testing.T) {
	pad := strings.Repeat("x", maxJWKSBytes+10)
	big, _ := counting(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(goodJWKS[:len(goodJWKS)-1] + `,"pad":"` + pad + `"}`))
	})
	if err := big.fetch(); err == nil {
		t.Fatal("oversized JWKS accepted")
	}
	small, _ := counting(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(goodJWKS)) })
	if err := small.fetch(); err != nil {
		t.Fatalf("normal JWKS rejected: %v", err)
	}
}
