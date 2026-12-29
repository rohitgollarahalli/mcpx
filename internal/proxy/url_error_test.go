package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// An unparseable server url must not put its password or query token into the
// startup/reload/-validate error (#368).
func TestNew_UnparseableURLErrorHidesCredentials(t *testing.T) {
	cases := map[string]string{
		"control char":   "http://user:pw-marker@host.example/mcp\x7f?token=tok-marker",
		"invalid escape": "http://user:pw-marker@host.example/%zz?token=tok-marker",
		"bad port":       "http://user:pw-marker@host.example:12ab/mcp?token=tok-marker",
		"ipv6 brackets":  "http://user:pw-marker@[::1/mcp?token=tok-marker",
		"escape in pass": "http://user:pw%zzmarkersecret@host.example/mcp?token=tok-marker",
		"no scheme":      "//user:pw-marker@host.example:abc/mcp?token=tok-marker",
		"slash in pass":  "http://user:pw-marker/tok-marker@host:1",
		"slash pass 2":   "http://u:pa/pw-marker@host.example:1",
		"space in host":  "http://user:pw-marker@ho st.example/mcp?token=tok-marker",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: raw, Transport: "http"}}}
			al, err := audit.New(config.AuditConfig{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = proxy.New(cfg, policy.New(cfg.Servers, cfg.Clients), al, integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), metrics.New(), nil)
			if err == nil {
				t.Fatal("expected an error for an unparseable url")
			}
			msg := err.Error()
			for _, secret := range []string{"pw-marker", "pw%zzmarker", "tok-marker", "token=", "host.example", "user"} {
				if strings.Contains(msg, secret) {
					t.Errorf("error leaks %q: %s", secret, msg)
				}
			}
			if !strings.Contains(msg, "parsing URL for server") || !strings.Contains(msg, `"up"`) {
				t.Errorf("error should name the server: %s", msg)
			}
		})
	}
}

// The URLs a config could once hold that redact.URL cannot clean (#368).
var oddBackendURLs = []string{
	"//SECRETU:SECRETPW@h/x?k=SECRETQ",
	"SECRETU:SECRETPW@h/x",
	"http://SECRETU:SECRETPW/x@h:1/",
	"http:///SECRETU:SECRETPW@h/",
}

func TestServersListHidesOddURLSecrets(t *testing.T) {
	for _, raw := range oddBackendURLs {
		cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: raw, Transport: "http"}}}
		al, _ := audit.New(config.AuditConfig{})
		gw, err := proxy.New(cfg, policy.New(cfg.Servers, cfg.Clients), al, integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), metrics.New(), nil)
		if err != nil {
			continue // refused at startup: nothing to print
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/servers", nil))
		for _, s := range []string{"SECRETU", "SECRETPW", "SECRETQ"} {
			if strings.Contains(rec.Body.String(), s) {
				t.Errorf("%q: /servers leaks %s: %s", raw, s, rec.Body.String())
			}
		}
	}
}
