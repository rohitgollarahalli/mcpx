package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

func TestWeakTokenWarnings(t *testing.T) {
	mk := func(a *config.AuthConfig) *config.Config { return &config.Config{Auth: a} }
	cases := []struct {
		name string
		cfg  *config.Config
		want int
	}{
		{"no auth block", mk(nil), 0},
		{"auth off", mk(&config.AuthConfig{Type: "bearer", Token: "short"}), 0},
		{"long token", mk(&config.AuthConfig{Enabled: true, Type: "bearer", Token: strings.Repeat("a", 16)}), 0},
		{"15 characters", mk(&config.AuthConfig{Enabled: true, Type: "bearer", Token: strings.Repeat("a", 15)}), 1},
		{"one character", mk(&config.AuthConfig{Enabled: true, Type: "api_key", Token: "x"}), 1},
		{"two short clients and one long", mk(&config.AuthConfig{Enabled: true, Type: "bearer", Clients: []config.ClientCredential{{Name: "a", Token: "1"}, {Name: "b", Token: "2"}, {Name: "c", Token: strings.Repeat("c", 32)}}}), 2},
		{"oauth has no gateway token", mk(&config.AuthConfig{Enabled: true, Type: "oauth", Token: "x"}), 0},
	}
	for _, c := range cases {
		got := weakTokenWarnings(c.cfg)
		if len(got) != c.want {
			t.Errorf("%s: %d warnings, want %d: %v", c.name, len(got), c.want, got)
		}
	}
	got := weakTokenWarnings(mk(&config.AuthConfig{Enabled: true, Type: "bearer", Clients: []config.ClientCredential{{Name: "alice", Token: "SECRETVALUE"}}}))
	if len(got) != 1 || !strings.Contains(got[0], `"alice"`) || strings.Contains(got[0], "SECRETVALUE") {
		t.Errorf("warning = %v, want the client name and not the token", got)
	}
}

func loginHandler(t *testing.T, trusted []string) (http.Handler, func() string) {
	return loginHandlerWith(t, trusted, 10)
}

func loginHandlerWith(t *testing.T, trusted []string, lockout int) (http.Handler, func() string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.log")
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(be.Close)
	cfg := &config.Config{
		Listen:         "127.0.0.1:8080",
		TrustedProxies: trusted,
		Servers:        []config.ServerConfig{{Name: "s", URL: be.URL, Transport: "http"}},
		Auth:           &config.AuthConfig{Enabled: true, Type: "bearer", Token: "a-long-enough-gateway-token", MaxFailedAttemptsPerMinute: lockout},
		Audit:          &config.AuditConfig{Enabled: true, Output: "file", Path: logPath},
	}
	h, al := buildHandler(cfg, metrics.New(), integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), nil)
	t.Cleanup(func() { al.Close() })
	return h, func() string { al.Close(); b, _ := os.ReadFile(logPath); return string(b) }
}

func login(h http.Handler, token, remote string, hdr map[string]string) int {
	r := httptest.NewRequest(http.MethodPost, "/mcp/s/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Host, r.RemoteAddr = "127.0.0.1:8080", remote
	r.Header.Set("Authorization", "Bearer "+token)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code
}

// The handler main builds limits failed logins per address and audits every
// refused credential without writing it.
func TestHandlerLimitsAndAuditsFailedLogins(t *testing.T) {
	h, read := loginHandler(t, nil)
	for i := 0; i < 10; i++ {
		if c := login(h, fmt.Sprintf("guess-%d-TOKENVALUE", i), "6.6.6.6:1", nil); c != 401 {
			t.Fatalf("guess %d = %d", i, c)
		}
	}
	if c := login(h, "guess-11-TOKENVALUE", "6.6.6.6:2", nil); c != 429 {
		t.Fatalf("after ten failures = %d, want 429", c)
	}
	if c := login(h, "a-long-enough-gateway-token", "6.6.6.6:3", nil); c != 429 {
		t.Errorf("correct token from the blocked address = %d, want 429", c)
	}
	if c := login(h, "a-long-enough-gateway-token", "7.7.7.7:1", nil); c != 200 {
		t.Errorf("correct token from another address = %d, want 200", c)
	}
	log := read()
	if n := strings.Count(log, `"status_code":401`); n != 10 {
		t.Errorf("%d audited 401s, want 10:\n%s", n, log)
	}
	if n := strings.Count(log, `"status_code":429`); n != 2 {
		t.Errorf("%d audited 429s, want 2", n)
	}
	if !strings.Contains(log, `"client_ip":"6.6.6.6"`) || !strings.Contains(log, `"allowed":false`) {
		t.Errorf("entries lack the address or allowed=false:\n%s", log)
	}
	if strings.Contains(log, "TOKENVALUE") || strings.Contains(log, "a-long-enough-gateway-token") {
		t.Errorf("the audit log holds a credential:\n%s", log)
	}
}

// X-Forwarded-For moves the count only when the peer is a trusted proxy.
func TestFailedLoginAddressFollowsTrustedProxies(t *testing.T) {
	h, _ := loginHandler(t, nil) // no trusted proxies: the header is ignored
	for i := 0; i < 10; i++ {
		login(h, "bad", "8.8.8.8:1", map[string]string{"X-Forwarded-For": fmt.Sprintf("1.1.1.%d", i)})
	}
	if c := login(h, "bad", "8.8.8.8:1", map[string]string{"X-Forwarded-For": "2.2.2.2"}); c != 429 {
		t.Errorf("untrusted X-Forwarded-For escaped the limit: %d", c)
	}
	h, _ = loginHandler(t, []string{"10.0.0.0/8"})
	for i := 0; i < 10; i++ {
		login(h, "bad", "10.0.0.5:1", map[string]string{"X-Forwarded-For": "3.3.3.3"})
	}
	if c := login(h, "bad", "10.0.0.5:2", map[string]string{"X-Forwarded-For": "3.3.3.3"}); c != 429 {
		t.Errorf("forwarded address of a trusted proxy not counted: %d", c)
	}
	if c := login(h, "a-long-enough-gateway-token", "10.0.0.5:3", map[string]string{"X-Forwarded-For": "4.4.4.4"}); c != 200 {
		t.Errorf("another forwarded client behind the same proxy = %d, want 200", c)
	}
}

// Off by default: 1,000 wrong tokens stay 401, a correct one still works, and
// every refused credential is audited without the credential.
func TestHandlerWithoutLockoutAuditsFailedLogins(t *testing.T) {
	h, read := loginHandlerWith(t, nil, 0)
	for i := 0; i < 1000; i++ {
		if c := login(h, fmt.Sprintf("guess-%d-TOKENVALUE", i), "6.6.6.6:1", nil); c != 401 {
			t.Fatalf("guess %d = %d, want 401 (lockout is off)", i, c)
		}
	}
	if c := login(h, "a-long-enough-gateway-token", "6.6.6.6:2", nil); c != 200 {
		t.Errorf("correct token after 1000 bad ones = %d", c)
	}
	log := read()
	if n := strings.Count(log, `"status_code":401`); n != 1000 {
		t.Errorf("%d audited 401s, want 1000", n)
	}
	if strings.Contains(log, `"status_code":429`) || strings.Contains(log, "TOKENVALUE") {
		t.Errorf("unexpected 429 or credential in the audit log")
	}
}

// On the operational endpoints a lockout 429 counts in mcpx_auth_failures_total
// like a 401 does.
func TestOpsLockoutCountsAsAuthFailure(t *testing.T) {
	mc := metrics.New()
	cfg := &config.Config{
		Listen:  "127.0.0.1:8080",
		Servers: []config.ServerConfig{{Name: "s", URL: "http://127.0.0.1:1", Transport: "http"}},
		Auth:    &config.AuthConfig{Enabled: true, Type: "bearer", Token: "a-long-enough-gateway-token", MaxFailedAttemptsPerMinute: 2},
		Ops:     &config.OpsConfig{RequireAuth: true},
	}
	h, al := buildHandler(cfg, mc, integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), nil)
	t.Cleanup(func() { al.Close() })
	get := func(token string) (int, string) {
		r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		r.Host, r.RemoteAddr = "127.0.0.1:8080", "9.9.9.9:1"
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}
	for i, want := range []int{401, 401, 429, 429} {
		if c, _ := get("wrong"); c != want {
			t.Fatalf("attempt %d = %d, want %d", i, c, want)
		}
	}
	rec := httptest.NewRecorder()
	mc.Handler()(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "mcpx_auth_failures_total 4\n") {
		t.Errorf("auth failures not 4:\n%s", grepLine(rec.Body.String(), "auth_failures"))
	}
}

func grepLine(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
