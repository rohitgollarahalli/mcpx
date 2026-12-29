package proxy

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// /health probes with what the gateway built for a server, so the TLS files
// are read once per build (#243): an http server with TLS settings gets the
// reverse proxy's own transport, an openapi server its in-process server's
// probe, and anything else nothing.
func TestHealthProbeUsesTheGatewaysOwnBackends(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := filepath.Join(dir, "api.json")
	if err := os.WriteFile(spec, []byte(`{"openapi":"3.1.0","info":{"title":"T","version":"1"},"paths":{"/x":{"get":{"operationId":"getX"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Servers: []config.ServerConfig{
		{Name: "pinned", Transport: "http", URL: ts.URL, TLS: &config.BackendTLSConfig{CAFile: ca}},
		{Name: "plain", Transport: "http", URL: "http://backend.invalid"},
		{Name: "api", Transport: "openapi", URL: "http://backend.invalid", OpenAPI: &config.OpenAPIConfig{Spec: spec}},
	}}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}

	pinned := gw.HealthTransport("pinned")
	if pinned == nil || pinned != gw.servers["pinned"].Proxy.Transport {
		t.Fatalf("HealthTransport(pinned) = %v, want the reverse proxy's transport %v", pinned, gw.servers["pinned"].Proxy.Transport)
	}
	for _, name := range []string{"plain", "api", "missing"} {
		if got := gw.HealthTransport(name); got != nil {
			t.Errorf("HealthTransport(%s) = %v, want nil", name, got)
		}
	}
	if gw.OpenAPIProbe("api") == nil {
		t.Error("OpenAPIProbe(api) = nil, want the in-process server's probe")
	}
	for _, name := range []string{"pinned", "plain", "missing"} {
		if gw.OpenAPIProbe(name) != nil {
			t.Errorf("OpenAPIProbe(%s) is set, want nil", name)
		}
	}

	// The transport trusts the pinned CA without reading the file again.
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: pinned}).Get(ts.URL)
	if err != nil {
		t.Fatalf("probe through the gateway's transport after the CA file was removed: %v", err)
	}
	_ = resp.Body.Close()
}
