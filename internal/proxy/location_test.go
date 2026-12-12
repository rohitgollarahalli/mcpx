package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
)

// A backend's redirect that repeats the key from the configured URL does not
// hand it to the client. Query pairs of the configured URL are dropped from
// Location; a Location that still holds a secret after that is dropped whole.
func TestLocationDoesNotRepeatURLSecrets(t *testing.T) {
	const secret = "SECRET-LOCATION"
	shapes := []struct{ name, in, want string }{
		{"relative with key", "/x?apikey=" + secret, "/x"},
		{"key and another param", "/x?apikey=" + secret + "&page=2", "/x?page=2"},
		{"another param first", "/x?page=2&apikey=" + secret, "/x?page=2"},
		{"absolute", "http://other.example/x?apikey=" + secret, "http://other.example/x"},
		{"configured non-secret pair", "/x?fmt=json&page=2", "/x?page=2"},
		{"query only", "?apikey=" + secret, ""},
		{"encoded value", "/x?apikey=SECRET%2DLOCATION", "/x"},
		{"key in path, encoded", "/x/SECRET%2DLOCATION/y", ""},
		{"key in path", "/x/" + secret + "/y", ""},
		{"key under another name", "/x?token=" + secret, ""},
		{"key in fragment", "/x#" + secret, ""},
		{"password of the url", "http://svc:PW-SECRET9@other.example/x", ""},
		{"fragment kept after the query is cleaned", "/x?apikey=" + secret + "#top", "/x#top"},
		{"fragment kept with another param", "/x?page=2#top", "/x?page=2#top"},
		{"nothing to hide", "/x?page=2", "/x?page=2"},
		{"same name, other value", "/x?apikey=other", "/x?apikey=other"},
		{"plain path", "/x/y", "/x/y"},
		{"unparsable with key", "http://h/a b%zz?apikey=" + secret, "http://h/a b%zz"},
		{"short value like a flag is not a secret", "/x?fmt=xml", "/x?fmt=xml"},
	}
	for _, s := range shapes {
		for _, status := range []int{http.StatusTemporaryRedirect, http.StatusCreated} {
			t.Run(s.name, func(t *testing.T) {
				backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header()["Location"] = []string{s.in} // as sent, no cleaning
					w.WriteHeader(status)
				}))
				t.Cleanup(backend.Close)
				u := strings.Replace(backend.URL, "http://", "http://svc:PW-SECRET9@", 1) + "/base?apikey=" + secret + "&fmt=json"
				cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: u, Transport: "http"}}}
				gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp/up/y", nil))
				if rec.Code != status {
					t.Fatalf("status %d, want %d", rec.Code, status)
				}
				got := rec.Header().Values("Location")
				if s.want == "" {
					if len(got) != 0 {
						t.Fatalf("Location = %q, want it removed", got)
					}
					return
				}
				if len(got) != 1 || got[0] != s.want {
					t.Fatalf("Location = %q, want %q", got, s.want)
				}
			})
		}
	}
}

// A reply with no Location is untouched, and so is a Location when the
// configured URL has no query or userinfo.
func TestLocationUntouchedWithoutURLSecrets(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/x?apikey=abc12345")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(backend.Close)
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: backend.URL + "/base", Transport: "http"}}}
	gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp/up/y", nil))
	if got := rec.Header().Get("Location"); got != "/x?apikey=abc12345" {
		t.Errorf("Location = %q", got)
	}
}

// Query values are hidden as text from 8 characters; shorter ones only when
// the whole name=value pair comes back.
func TestLocationSecretLengthBoundary(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"/x?other=12345678", ""},
		{"/x?other=1234567", "/x?other=1234567"},
		{"/x/12345678", ""},
		{"/x/1234567", "/x/1234567"},
	} {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Location"] = []string{c.in}
			w.WriteHeader(http.StatusFound)
		}))
		t.Cleanup(backend.Close)
		cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: backend.URL + "/base?a=12345678&b=1234567", Transport: "http"}}}
		gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp/up/y", nil))
		if got := rec.Header().Get("Location"); got != c.want {
			t.Errorf("Location %q -> %q, want %q", c.in, got, c.want)
		}
	}
}

// What the Location cleaning does not cover, as docs/configuration.md says:
// the body of a redirect and the Refresh, Content-Location and Link headers
// are passed on as the backend sent them, and a secret that comes back
// encoded again is not recognised.
func TestRedirectBodyAndOtherHeadersAreNotCleaned(t *testing.T) {
	const secret = "SECRET-LOCATION"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/x?token=%2553ECRET-LOCATION") // encoded twice
		w.Header().Set("Refresh", "0; url=/x?apikey="+secret)
		w.Header().Set("Content-Location", "/x?apikey="+secret)
		w.Header().Set("Link", "</x?apikey="+secret+">; rel=next")
		w.WriteHeader(http.StatusTemporaryRedirect)
		w.Write([]byte(`<a href="/x?apikey=` + secret + `">moved</a>`))
	}))
	t.Cleanup(backend.Close)
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: backend.URL + "/base?apikey=" + secret, Transport: "http"}}}
	gw := newGatewayFromConfig(t, cfg, integrity.ModeOff)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp/up/y", nil))
	if got := rec.Header().Get("Location"); got != "/x?token=%2553ECRET-LOCATION" {
		t.Errorf("Location = %q", got)
	}
	for _, h := range []string{"Refresh", "Content-Location", "Link"} {
		if !strings.Contains(rec.Header().Get(h), secret) {
			t.Errorf("%s was changed: %q", h, rec.Header().Get(h))
		}
	}
	if !strings.Contains(rec.Body.String(), secret) {
		t.Errorf("redirect body was changed: %q", rec.Body.String())
	}
}
