package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestHealthyBackend(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	checker := NewChecker([]ServerInfo{
		{Name: "test-server", URL: backend.URL},
	}, "0.1.0")

	report := checker.Check(context.Background())

	if report.Status != "healthy" {
		t.Errorf("expected healthy, got %s", report.Status)
	}
	if len(report.Servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(report.Servers))
	}
	if !report.Servers[0].Healthy {
		t.Error("expected server to be healthy")
	}
	if report.Servers[0].LatencyMs <= 0 {
		t.Error("expected positive latency")
	}
}

func TestUnhealthyBackend(t *testing.T) {
	checker := NewChecker([]ServerInfo{
		{Name: "dead-server", URL: "http://127.0.0.1:1"},
	}, "0.1.0")

	report := checker.Check(context.Background())

	if report.Status != "unhealthy" {
		t.Errorf("expected unhealthy, got %s", report.Status)
	}
	if report.Servers[0].Healthy {
		t.Error("expected server to be unhealthy")
	}
	if report.Servers[0].Error == "" {
		t.Error("expected error message")
	}
}

func TestDegradedStatus(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	checker := NewChecker([]ServerInfo{
		{Name: "healthy-server", URL: backend.URL},
		{Name: "dead-server", URL: "http://127.0.0.1:1"},
	}, "0.1.0")

	report := checker.Check(context.Background())

	if report.Status != "degraded" {
		t.Errorf("expected degraded, got %s", report.Status)
	}
}

func TestPolicySummaryIncluded(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	checker := NewChecker([]ServerInfo{
		{
			Name: "fs",
			URL:  backend.URL,
			Policy: &PolicySummary{
				AllowTools: []string{"read_file"},
				DenyTools:  []string{"delete_file"},
			},
		},
	}, "0.1.0")

	report := checker.Check(context.Background())

	if report.Servers[0].Policy == nil {
		t.Fatal("expected policy summary")
	}
	if len(report.Servers[0].Policy.AllowTools) != 1 || report.Servers[0].Policy.AllowTools[0] != "read_file" {
		t.Error("expected allow_tools to contain read_file")
	}
}

func TestHandlerReturns503WhenUnhealthy(t *testing.T) {
	checker := NewChecker([]ServerInfo{
		{Name: "dead", URL: "http://127.0.0.1:1"},
	}, "0.1.0")

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()
	checker.Handler()(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", w.Code)
	}

	var report Report
	if err := json.NewDecoder(w.Body).Decode(&report); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if report.Status != "unhealthy" {
		t.Errorf("expected unhealthy status in body, got %s", report.Status)
	}
}

func TestVersionInReport(t *testing.T) {
	checker := NewChecker(nil, "1.2.3")
	report := checker.Check(context.Background())

	if report.Version != "1.2.3" {
		t.Errorf("expected version 1.2.3, got %s", report.Version)
	}
}

func TestNoServersIsHealthy(t *testing.T) {
	checker := NewChecker(nil, "0.1.0")
	report := checker.Check(context.Background())

	if report.Status != "healthy" {
		t.Errorf("expected healthy with no servers, got %s", report.Status)
	}
}

// TestProbeUsesServerTransport checks a backend's own transport (carrying
// its TLS trust settings) is used for the probe.
func TestProbeUsesServerTransport(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer backend.Close()

	c := NewChecker([]ServerInfo{
		{Name: "default", URL: backend.URL},
		{Name: "trusted", URL: backend.URL, Transport: backend.Client().Transport},
	}, "0.1.0")
	r := c.Check(context.Background())
	if r.Servers[0].Healthy {
		t.Error("probe without the backend's CA should fail verification")
	}
	if !r.Servers[1].Healthy {
		t.Errorf("probe with the backend's transport failed: %s", r.Servers[1].Error)
	}
}

// The probe error of a backend whose URL carries a key does not repeat the key.
func TestProbeErrorHasNoURLSecrets(t *testing.T) {
	for name, url := range map[string]string{
		"unreachable": "http://svc:SECRET-IN-URL@127.0.0.1:1/base?apikey=SECRET-IN-URL",
		"invalid":     "http://svc:SECRET-IN-URL@127.0.0.1:1/ba se%zz?apikey=SECRET-IN-URL",
	} {
		t.Run(name, func(t *testing.T) {
			report := NewChecker([]ServerInfo{{Name: "s", URL: url}}, "0").Check(context.Background())
			st := report.Servers[0]
			if st.Error == "" {
				t.Fatal("expected an error")
			}
			for _, s := range []string{st.Error, st.URL} {
				if strings.Contains(s, "SECRET-IN-URL") || strings.Contains(s, "apikey") {
					t.Errorf("leaks the URL secret: %q", s)
				}
			}
		})
	}
}

// A probe function (stdio) may return an error that quotes a URL.
func TestProbeFuncErrorHasNoURLSecrets(t *testing.T) {
	probe := func(context.Context) error {
		return errors.New(`Get "http://svc:SECRET-IN-URL@h.example/x?apikey=SECRET-IN-URL": boom`)
	}
	st := NewChecker([]ServerInfo{{Name: "s", URL: "stdio:cmd", Probe: probe}}, "0").Check(context.Background()).Servers[0]
	if strings.Contains(st.Error, "SECRET-IN-URL") || !strings.Contains(st.Error, "boom") {
		t.Errorf("error = %q", st.Error)
	}
}

// A backend that answers the probe with a redirect whose target repeats a key
// must not get it printed in the error, relative or absolute target alike.
func TestProbeRedirectTargetHasNoSecrets(t *testing.T) {
	for name, loc := range map[string]string{
		"relative":          "/x?apikey=SECRET-IN-URL",
		"relative no slash": "x?apikey=SECRET-IN-URL",
		"query only":        "?apikey=SECRET-IN-URL",
		"absolute":          "http://u:SECRET-IN-URL@other.example/x?apikey=SECRET-IN-URL#SECRET-IN-URL",
		"protocol relative": "//u:SECRET-IN-URL@other.example/x?apikey=SECRET-IN-URL",
	} {
		t.Run(name, func(t *testing.T) {
			loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusTemporaryRedirect)
			}))
			t.Cleanup(loop.Close)
			st := NewChecker([]ServerInfo{{Name: "s", URL: loop.URL + "/base?apikey=SECRET-IN-URL"}}, "0").Check(context.Background()).Servers[0]
			if st.Error == "" {
				t.Fatalf("expected an error, got %+v", st)
			}
			if strings.Contains(st.Error, "SECRET-IN-URL") || strings.Contains(st.Error, "apikey") {
				t.Errorf("error leaks the redirect target: %q", st.Error)
			}
		})
	}
}

func TestProbeFuncURLErrorHasNoSecrets(t *testing.T) {
	probe := func(context.Context) error {
		return &url.Error{Op: "Get", URL: "/x?apikey=SECRET-IN-URL", Err: errors.New("boom")}
	}
	st := NewChecker([]ServerInfo{{Name: "s", URL: "stdio:cmd", Probe: probe}}, "0").Check(context.Background()).Servers[0]
	if strings.Contains(st.Error, "SECRET-IN-URL") || !strings.Contains(st.Error, "boom") {
		t.Errorf("error = %q", st.Error)
	}
}
