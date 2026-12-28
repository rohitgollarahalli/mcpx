package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHealthyBackend(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	checker := NewChecker([]ServerInfo{
		{Name: "test-server", URL: backend.URL},
	}, "0.1.0", time.Now())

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
	}, "0.1.0", time.Now())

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
	}, "0.1.0", time.Now())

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
	}, "0.1.0", time.Now())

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
	}, "0.1.0", time.Now())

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
	checker := NewChecker(nil, "1.2.3", time.Now())
	report := checker.Check(context.Background())

	if report.Version != "1.2.3" {
		t.Errorf("expected version 1.2.3, got %s", report.Version)
	}
}

func TestNoServersIsHealthy(t *testing.T) {
	checker := NewChecker(nil, "0.1.0", time.Now())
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
	}, "0.1.0", time.Now())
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
			report := NewChecker([]ServerInfo{{Name: "s", URL: url}}, "0", time.Now()).Check(context.Background())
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
	st := NewChecker([]ServerInfo{{Name: "s", URL: "stdio:cmd", Probe: probe}}, "0", time.Now()).Check(context.Background()).Servers[0]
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
			st := NewChecker([]ServerInfo{{Name: "s", URL: loop.URL + "/base?apikey=SECRET-IN-URL"}}, "0", time.Now()).Check(context.Background()).Servers[0]
			if !st.Healthy {
				t.Fatalf("a redirect is an answer, expected healthy, got %+v", st)
			}
			c := NewChecker([]ServerInfo{{Name: "s", URL: loop.URL + "/base?apikey=SECRET-IN-URL"}}, "0", time.Now())
			rec := httptest.NewRecorder()
			c.Handler()(rec, httptest.NewRequest("GET", "/health", nil))
			for _, out := range []string{st.Error, st.URL, rec.Body.String()} { // every place the target could reach
				if strings.Contains(out, "SECRET-IN-URL") || strings.Contains(out, "apikey") {
					t.Errorf("output leaks the URL or the redirect target: %q", out)
				}
			}
		})
	}
}

func TestProbeFuncURLErrorHasNoSecrets(t *testing.T) {
	probe := func(context.Context) error {
		return &url.Error{Op: "Get", URL: "/x?apikey=SECRET-IN-URL", Err: errors.New("boom")}
	}
	st := NewChecker([]ServerInfo{{Name: "s", URL: "stdio:cmd", Probe: probe}}, "0", time.Now()).Check(context.Background()).Servers[0]
	if strings.Contains(st.Error, "SECRET-IN-URL") || !strings.Contains(st.Error, "boom") {
		t.Errorf("error = %q", st.Error)
	}
}

// The probe never follows a redirect: the Location is chosen by the backend
// (or whoever controls its reply) and the endpoint needs no credentials.
func TestProbeDoesNotFollowRedirects(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		for _, viaTransport := range []bool{false, true} {
			var hits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
			t.Cleanup(target.Close)
			back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", target.URL+"/latest/meta-data")
				w.WriteHeader(code)
			}))
			t.Cleanup(back.Close)
			info := ServerInfo{Name: "s", URL: back.URL}
			if viaTransport {
				info.Transport = http.DefaultTransport
			}
			st := NewChecker([]ServerInfo{info}, "0", time.Now()).Check(context.Background()).Servers[0]
			if hits.Load() != 0 {
				t.Errorf("code %d transport=%v: the redirect target was requested", code, viaTransport)
			}
			if !st.Healthy {
				t.Errorf("code %d transport=%v: %+v", code, viaTransport, st)
			}
		}
	}
}

func TestCheckBoundsConcurrentProbes(t *testing.T) {
	var cur, peak atomic.Int32
	probe := func(ctx context.Context) error {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		cur.Add(-1)
		return nil
	}
	var infos []ServerInfo
	for i := 0; i < 40; i++ {
		infos = append(infos, ServerInfo{Name: "s", URL: "stdio:x", Probe: probe})
	}
	NewChecker(infos, "0", time.Now()).Check(context.Background())
	if p := peak.Load(); p > maxConcurrentProbes || p < 2 {
		t.Errorf("peak concurrent probes = %d, want 2..%d", p, maxConcurrentProbes)
	}
}

func countingChecker(ttl time.Duration, delay time.Duration) (*Checker, *atomic.Int32) {
	var n atomic.Int32
	c := NewChecker([]ServerInfo{{Name: "s", URL: "stdio:x", Probe: func(context.Context) error {
		n.Add(1)
		time.Sleep(delay)
		return nil
	}}}, "0", time.Now())
	c.SetCacheTTL(ttl)
	return c, &n
}

func TestCachedReusesReportWithinTTL(t *testing.T) {
	c, n := countingChecker(time.Hour, 0)
	for i := 0; i < 20; i++ {
		if _, err := c.Cached(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n.Load() != 1 {
		t.Errorf("probes = %d, want 1", n.Load())
	}
}

func TestCachedRefreshesAfterTTL(t *testing.T) {
	c, n := countingChecker(20*time.Millisecond, 0)
	c.Cached(context.Background())
	time.Sleep(100 * time.Millisecond)
	c.Cached(context.Background())
	if n.Load() != 2 {
		t.Errorf("probes = %d, want 2", n.Load())
	}
}

func TestCachedSingleFlight(t *testing.T) {
	c, n := countingChecker(0, 150*time.Millisecond) // no reuse: only the flight is shared
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Cached(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n.Load() > 2 { // 30 goroutines start within the 150ms refresh; a straggler may start a second
		t.Errorf("probes = %d for 30 concurrent callers", n.Load())
	}
}

func TestCachedCallerCancelDoesNotPoisonTheReport(t *testing.T) {
	c, n := countingChecker(time.Hour, 100*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { _, err := c.Cached(ctx); errc <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-errc; err == nil {
		t.Error("cancelled caller got a report")
	}
	r, err := c.Cached(context.Background())
	if err != nil || r.Status != "healthy" {
		t.Errorf("next caller: %v %+v", err, r)
	}
	if n.Load() != 1 {
		t.Errorf("probes = %d, want 1 (the refresh the first caller started)", n.Load())
	}
}

func TestHandlerServesCachedReport(t *testing.T) {
	c, n := countingChecker(time.Hour, 0)
	h := c.Handler()
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("GET", "/health", nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status": "healthy"`) {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
	}
	if n.Load() != 1 {
		t.Errorf("probes = %d, want 1", n.Load())
	}
}

// The time limit of a probe starts when the probe does, not when the check
// does: backends that each take well under the limit are all healthy however
// many of them queue behind the concurrency cap.
func TestProbeTimeoutIsPerProbe(t *testing.T) {
	old := probeTimeout
	probeTimeout = 400 * time.Millisecond
	t.Cleanup(func() { probeTimeout = old })
	slow := func(ctx context.Context) error {
		select {
		case <-time.After(300 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var infos []ServerInfo
	for i := 0; i < 30; i++ { // 4 waves of 8: 1.2 s in all, three times the limit of one probe
		infos = append(infos, ServerInfo{Name: "s", URL: "stdio:x", Probe: slow})
	}
	c := NewChecker(infos, "0", time.Now())
	r, err := c.Cached(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "healthy" {
		n := 0
		for _, s := range r.Servers {
			if s.Healthy {
				n++
			}
		}
		t.Errorf("status %s, %d of 30 healthy", r.Status, n)
	}
}

// A probe that really is too slow is cut at its own limit.
func TestProbeTimeoutStillCutsASlowProbe(t *testing.T) {
	old := probeTimeout
	probeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { probeTimeout = old })
	c := NewChecker([]ServerInfo{{Name: "s", URL: "stdio:x", Probe: func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}}}, "0", time.Now())
	start := time.Now()
	r := c.Check(context.Background())
	if r.Servers[0].Healthy || time.Since(start) > 3*time.Second {
		t.Errorf("healthy=%v after %v", r.Servers[0].Healthy, time.Since(start))
	}
}

func TestDefaultCacheTTLIsThreeSeconds(t *testing.T) {
	if DefaultCacheTTL != 3*time.Second || NewChecker(nil, "0", time.Now()).cacheTTL != DefaultCacheTTL {
		t.Errorf("default report reuse is %v", NewChecker(nil, "0", time.Now()).cacheTTL)
	}
}

// The time one refresh may take grows with the number of backends: waves of
// maxConcurrentProbes probes of probeTimeout each, plus the slack. A fixed
// limit would cut off the later waves of a large installation.
func TestRefreshTimeoutScalesWithServers(t *testing.T) {
	for _, n := range []int{0, 1, 8, 9, 24, 25, 100, 1000} {
		waves := time.Duration((n + maxConcurrentProbes - 1) / maxConcurrentProbes)
		got := refreshTimeout(n)
		if got < waves*probeTimeout+refreshSlack || got > (waves+1)*probeTimeout+refreshSlack {
			t.Errorf("refreshTimeout(%d) = %v, want %v plus up to one probe time", n, got, waves*probeTimeout+refreshSlack)
		}
	}
	if refreshTimeout(100) <= 15*time.Second {
		t.Error("refreshTimeout(100) is not above a fixed 15 s")
	}
}

// TestUptimeCountsFromStart checks uptime counts from the start time passed in,
// which a reload keeps, and not from when the Checker was built.
func TestUptimeCountsFromStart(t *testing.T) {
	start := time.Now().Add(-90 * time.Second)
	if got := NewChecker(nil, "0", start).Check(context.Background()).Uptime; got != "1m 30s" {
		t.Errorf("uptime = %q, want %q", got, "1m 30s")
	}
}

func TestHealthURLHidesOddURLSecrets(t *testing.T) {
	for _, raw := range []string{
		"//SECRETU:SECRETPW@h/x?k=SECRETQ",
		"SECRETU:SECRETPW@h/x",
		"http://SECRETU:SECRETPW/x@h:1/",
		"http:///SECRETU:SECRETPW@h/",
	} {
		rep := NewChecker([]ServerInfo{{Name: "s", URL: raw}}, "0", time.Now()).Check(context.Background())
		b, _ := json.Marshal(rep)
		for _, s := range []string{"SECRETU", "SECRETPW", "SECRETQ"} {
			if strings.Contains(string(b), s) {
				t.Errorf("%q: report leaks %s: %s", raw, s, b)
			}
		}
	}
}
