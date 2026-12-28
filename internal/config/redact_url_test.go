package config

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A URL with a key in it is not repeated in the error of a bad tls block.
func TestTLSURLErrorHasNoSecrets(t *testing.T) {
	c := &Config{Listen: ":8080", Servers: []ServerConfig{{Name: "s", URL: "http://u:SECRET-IN-URL@h.example/mcp?k=SECRET-IN-URL", Transport: "http", TLS: &BackendTLSConfig{}}}}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "tls requires an https:// url") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "SECRET-IN-URL") {
		t.Errorf("error leaks the URL secret: %v", err)
	}
}

var urlSecretWords = []string{"SECRETPW", "SECRETTOK", "SECRETUSER", "SECRETU", "SECRETQ"}

func assertNoURLSecrets(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, s := range urlSecretWords {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error leaks %q: %v", s, err)
		}
	}
}

// Every config URL printed in a validation error is cleaned, also when it has
// no scheme or does not parse (#368).
func TestConfigURLErrorsHaveNoSecrets(t *testing.T) {
	for _, raw := range []string{
		"//SECRETUSER:SECRETPW@h.example/mcp?t=SECRETTOK",
		"SECRETUSER:SECRETPW@h.example",
		"http://SECRETUSER:SECRETPW/x@h.example:1",
		`http://SECRETUSER:SECRETPW"x@h.example`,
	} {
		c := &Config{Listen: ":8080", Servers: []ServerConfig{{Name: "s", URL: raw, Transport: "http", TLS: &BackendTLSConfig{}}}}
		assertNoURLSecrets(t, c.Validate())
	}
}

// The spec's servers entry is cleaned in the base URL errors.
func TestSpecServerURLErrorsHaveNoSecrets(t *testing.T) {
	for _, raw := range []string{
		"//SECRETUSER:SECRETPW@h.example/v1?t=SECRETTOK",
		"http://SECRETUSER:SECRETPW/x@h.example:1/v1",
	} {
		spec := strings.Replace(testSpec, "https://api.pets.example.com/v1", raw, 1)
		_, err := writeOpenAPIConfig(t, spec, `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json"}}`)
		assertNoURLSecrets(t, err)
	}
}

func TestSpecServerURLWithHeadersHasNoSecrets(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) }))
	defer srv.Close()
	for _, raw := range []string{"//SECRETUSER:SECRETPW@h.example/v1?t=SECRETTOK", "http://SECRETUSER:SECRETPW/x@h.example:1/v1"} {
		body = strings.Replace(testSpec, "https://api.pets.example.com/v1", raw, 1)
		_, err := writeOpenAPIConfig(t, "", `{"name": "p", "transport": "openapi", "headers": {"X-API-Key": "k"}, "openapi": {"spec": "`+srv.URL+`/openapi.json"}}`)
		assertNoURLSecrets(t, err)
	}
}

func TestOAuthResourceParseErrorHasNoSecrets(t *testing.T) {
	err := validateOAuthResource(`http://SECRETUSER:SECRETPW"x@h.example:x/p?t=SECRETTOK`)
	assertNoURLSecrets(t, err)
}

func TestValidateRejectsUnusableBackendURLs(t *testing.T) {
	for _, raw := range []string{
		"//SECRETU:SECRETPW@h/x?k=SECRETQ",
		"SECRETU:SECRETPW@h/x",
		"http://SECRETU:SECRETPW/x@h:1/",
		"http:///SECRETU:SECRETPW@h/",
		"SECRETPW@host",
		"tok_SECRETPW",
		"SECRETPW@host/x",
		"ftp://SECRETU:SECRETPW@h/x?k=SECRETQ",
	} {
		for _, tr := range []string{"", "http", "sse"} {
			c := &Config{Listen: ":8080", Servers: []ServerConfig{{Name: "s", URL: raw, Transport: tr}}}
			err := c.Validate()
			if err == nil {
				t.Errorf("%q (%s): Validate accepted it", raw, tr)
				continue
			}
			for _, s := range []string{"SECRETU", "SECRETPW", "SECRETQ"} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("%q: error leaks %s: %v", raw, s, err)
				}
			}
		}
	}
}

func TestCheckRemoteBaseURLHasNoSecrets(t *testing.T) {
	base, _ := url.Parse("https://SECRETU:SECRETPW@other.example/v1?key=SECRETQ")
	err := checkRemoteBaseURL("https://spec.example/openapi.json", base, false)
	assertNoURLSecrets(t, err)
	base, _ = url.Parse("http://SECRETU:SECRETPW@spec.example/v1?key=SECRETQ")
	err = checkRemoteBaseURL("https://spec.example/openapi.json", base, false)
	assertNoURLSecrets(t, err)
}
