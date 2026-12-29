// Package health provides deep health checking for mcpx and its backends.
//
// Unlike the basic /health endpoint, this package probes each registered
// backend server and reports individual status, latency, and capabilities.
// Useful for dashboards, alerting, and debugging connectivity issues.
package health

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/redact"
)

// Status represents the health of a single backend server.
type Status struct {
	Name      string         `json:"name"`
	URL       string         `json:"url"`
	Healthy   bool           `json:"healthy"`
	LatencyMs float64        `json:"latency_ms,omitempty"`
	Error     string         `json:"error,omitempty"`
	CheckedAt time.Time      `json:"checked_at"`
	Policy    *PolicySummary `json:"policy,omitempty"`
}

// PolicySummary is a brief view of the policy applied to a server.
type PolicySummary struct {
	ReadOnly   bool     `json:"read_only,omitempty"`
	AllowTools []string `json:"allow_tools,omitempty"`
	DenyTools  []string `json:"deny_tools,omitempty"`
}

// Report is the full health check response.
type Report struct {
	Status    string    `json:"status"` // "healthy", "degraded", "unhealthy"
	Version   string    `json:"version"`
	Uptime    string    `json:"uptime"`
	Servers   []Status  `json:"servers"`
	Timestamp time.Time `json:"timestamp"`
}

// ServerInfo holds the info needed to probe a backend. Probe, when set,
// replaces the default HTTP GET — backends without a URL to poke (stdio
// child processes) report their health through it.
type ServerInfo struct {
	Name   string
	URL    string
	Policy *PolicySummary
	Probe  func(ctx context.Context) error
	// Transport, when set, carries the backend's TLS settings (private CA,
	// client certificate) for the default HTTP probe.
	Transport http.RoundTripper
}

// Checker performs health checks against registered backends.
type Checker struct {
	servers   []ServerInfo
	version   string
	startTime time.Time
	client    *http.Client

	// cacheTTL is how long Handler reuses a report, so callers of /health
	// (which needs no credentials by default) cannot make the gateway probe
	// every backend on every request.
	cacheTTL time.Duration
	mu       sync.Mutex
	cached   *Report
	cachedAt time.Time
	flight   chan struct{} // non-nil while a refresh runs; closed when it ends
}

const (
	// DefaultCacheTTL is how long /health reuses a report.
	DefaultCacheTTL = 3 * time.Second
	// maxConcurrentProbes bounds the probes one check runs at once.
	maxConcurrentProbes = 8
	// refreshSlack is added to the time the probes of one refresh may take
	// in all (see refreshTimeout).
	refreshSlack = 5 * time.Second
)

// probeTimeout is how long one probe may take, counted from when it starts
// (after it got one of the maxConcurrentProbes slots), not from when the check
// started. A variable only so that a test can shorten it.
var probeTimeout = 5 * time.Second

// refreshTimeout bounds one refresh for n servers: probes run in waves of
// maxConcurrentProbes, each wave at most probeTimeout.
func refreshTimeout(n int) time.Duration {
	return time.Duration(n/maxConcurrentProbes+1)*probeTimeout + refreshSlack
}

// noRedirect makes a client return a 3xx reply as it is instead of following
// it: the Location of a backend is not somewhere the gateway should go.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// NewChecker creates a Checker for the given backend servers. start is when
// the process started: a config reload builds a new Checker, and uptime must
// keep counting from the first start, not from the reload.
func NewChecker(servers []ServerInfo, version string, start time.Time) *Checker {
	return &Checker{
		servers:   servers,
		version:   version,
		startTime: start,
		client: &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: noRedirect,
		},
		cacheTTL: DefaultCacheTTL,
	}
}

// Check probes all backends concurrently and returns a Report.
func (c *Checker) Check(ctx context.Context) Report {
	statuses := make([]Status, len(c.servers))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentProbes)

	for i, srv := range c.servers {
		wg.Add(1)
		go func(idx int, s ServerInfo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			statuses[idx] = c.probe(pctx, s)
		}(i, srv)
	}
	wg.Wait()

	// Determine overall status
	overall := "healthy"
	unhealthyCount := 0
	for _, s := range statuses {
		if !s.Healthy {
			unhealthyCount++
		}
	}
	if unhealthyCount == len(statuses) && len(statuses) > 0 {
		overall = "unhealthy"
	} else if unhealthyCount > 0 {
		overall = "degraded"
	}

	uptime := time.Since(c.startTime)
	return Report{
		Status:    overall,
		Version:   c.version,
		Uptime:    formatDuration(uptime),
		Servers:   statuses,
		Timestamp: time.Now().UTC(),
	}
}

// probe checks a single backend by making an HTTP request.
func (c *Checker) probe(ctx context.Context, srv ServerInfo) Status {
	start := time.Now()
	status := Status{
		Name:      srv.Name,
		URL:       redact.ConfigURL(srv.URL),
		CheckedAt: time.Now().UTC(),
		Policy:    srv.Policy,
	}

	if srv.Probe != nil {
		if err := srv.Probe(ctx); err != nil {
			status.Error = redact.Err(err)
			return status
		}
		status.Healthy = true
		status.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
		return status
	}

	req, err := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
	if err != nil {
		// The parse error quotes the URL, which may carry a key.
		status.Error = "invalid url"
		return status
	}

	client := c.client
	if srv.Transport != nil {
		client = &http.Client{Timeout: c.client.Timeout, Transport: srv.Transport, CheckRedirect: noRedirect}
	}
	resp, err := client.Do(req)
	latency := time.Since(start)
	status.LatencyMs = float64(latency.Microseconds()) / 1000.0

	if err != nil {
		// The error of the client quotes the URL, which may carry a key.
		status.Error = "unreachable: " + redact.Err(err)
		return status
	}
	defer resp.Body.Close()

	// Any response means the server is alive
	status.Healthy = true
	if resp.StatusCode >= 500 {
		status.Healthy = false
		status.Error = fmt.Sprintf("server error: %d", resp.StatusCode)
	}

	return status
}

// SetCacheTTL sets how long Handler reuses a report; zero or less turns the
// reuse off (every request probes).
func (c *Checker) SetCacheTTL(d time.Duration) {
	c.mu.Lock()
	c.cacheTTL = d
	c.mu.Unlock()
}

// Cached returns a report no older than the cache TTL. Callers that arrive
// while a refresh runs wait for it and share its report, so any number of
// concurrent callers cause one round of probes. The refresh does not depend on
// the context of the caller that started it; a caller whose context ends stops
// waiting and gets ctx.Err().
func (c *Checker) Cached(ctx context.Context) (Report, error) {
	for {
		c.mu.Lock()
		if c.cacheTTL > 0 && c.cached != nil && time.Since(c.cachedAt) < c.cacheTTL {
			r := *c.cached
			c.mu.Unlock()
			return r, nil
		}
		if c.flight == nil {
			done := make(chan struct{})
			c.flight = done
			c.mu.Unlock()
			// The refresh is shared by every caller, so it must not end with the
			// context of the one that started it.
			go func() { //nolint:gosec // G118: deliberately detached from the request
				rctx, cancel := context.WithTimeout(context.Background(), refreshTimeout(len(c.servers)))
				defer cancel()
				var r Report
				defer func() { // settle the flight on every way out of this goroutine
					c.mu.Lock()
					if r.Status != "" {
						c.cached, c.cachedAt = &r, time.Now()
					}
					c.flight = nil
					c.mu.Unlock()
					close(done)
				}()
				r = c.Check(rctx)
			}()
			continue
		}
		wait := c.flight
		c.mu.Unlock()
		select {
		case <-wait:
			// With the reuse off, the report that just finished is still the
			// one this caller was waiting for.
			c.mu.Lock()
			if c.cached != nil {
				r := *c.cached
				c.mu.Unlock()
				return r, nil
			}
			c.mu.Unlock()
		case <-ctx.Done():
			return Report{}, ctx.Err()
		}
	}
}

// Handler returns an http.HandlerFunc for the deep health endpoint.
func (c *Checker) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		report, err := c.Cached(r.Context())
		if err != nil {
			return // the client went away
		}

		w.Header().Set("Content-Type", "application/json")
		switch report.Status {
		case "unhealthy":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "degraded":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}

		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(report)
	}
}

// formatDuration produces a human-readable duration string.
func formatDuration(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60

	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm %ds", days, hours, minutes, seconds)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm %ds", hours, minutes, seconds)
	}
	if minutes > 0 {
		return fmt.Sprintf("%dm %ds", minutes, seconds)
	}
	return fmt.Sprintf("%ds", seconds)
}
