package metrics

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Check the exposed samples, including missing, duplicate and unexpected series.
func assertLatencySamples(t *testing.T, body, server string, buckets []int, sum string, count int) {
	t.Helper()
	bounds := []string{"1", "5", "10", "25", "50", "100", "250", "500", "1000", "5000", "10000", "+Inf"}
	if len(buckets) != len(bounds) {
		t.Fatal("expected counts must cover all histogram bounds")
	}
	want := make(map[string]string)
	for i, bound := range bounds {
		want[fmt.Sprintf("mcpx_request_duration_ms_bucket{server=%q,le=%q}", server, bound)] = fmt.Sprint(buckets[i])
	}
	want[fmt.Sprintf("mcpx_request_duration_ms_sum{server=%q}", server)] = sum
	want[fmt.Sprintf("mcpx_request_duration_ms_count{server=%q}", server)] = fmt.Sprint(count)
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "mcpx_request_duration_ms_") || !strings.Contains(line, fmt.Sprintf("{server=%q,", server)) && !strings.Contains(line, fmt.Sprintf("{server=%q}", server)) {
			continue
		}
		name, value, ok := strings.Cut(line, " ")
		if expected, exists := want[name]; !ok || !exists {
			t.Errorf("unexpected or duplicate histogram sample: %s", line)
		} else if value != expected {
			t.Errorf("%s = %s, want %s", name, value, expected)
		}
		delete(want, name)
	}
	for name := range want {
		t.Errorf("missing histogram sample: %s", name)
	}
}

func TestInitServerLatency(t *testing.T) {
	c := New()
	if strings.Contains(getMetrics(t, c), "mcpx_request_duration_ms_bucket{") {
		t.Fatal("unobserved servers should remain lazy until initialized")
	}
	c.InitServerLatency("a")
	c.InitServerLatency("b")
	body := getMetrics(t, c)
	for _, server := range []string{"a", "b"} {
		assertLatencySamples(t, body, server, make([]int, 12), "0.000", 0)
	}
	for _, metric := range []string{"mcpx_requests_total", "mcpx_tool_calls_total", "mcpx_policy_decisions_total", "mcpx_dlp_findings_total", "mcpx_cache_lookups_total"} {
		if strings.Contains(body, metric+"{") {
			t.Errorf("histogram initialization unexpectedly created %s samples", metric)
		}
	}
}

func TestLatencySlowFirstRequest(t *testing.T) {
	for _, initialized := range []bool{false, true} {
		t.Run(fmt.Sprintf("initialized=%t", initialized), func(t *testing.T) {
			c := New()
			if initialized {
				c.InitServerLatency("a")
			}
			c.RecordRequest("a", "tools/call", 200, 800*time.Millisecond)
			// Scrape before any fast request can create the lower buckets.
			assertLatencySamples(t, getMetrics(t, c), "a", []int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1}, "800.000", 1)
		})
	}
}

func TestLatencyInitializationPreservesObservations(t *testing.T) {
	c := New()
	c.RecordRequest("a", "tools/call", 200, 800*time.Millisecond)
	for i := 0; i < 3; i++ {
		c.InitServerLatency("a")
	}
	c.InitServerLatency("b")
	body := getMetrics(t, c)
	assertLatencySamples(t, body, "a", []int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1}, "800.000", 1)
	assertLatencySamples(t, body, "b", make([]int, 12), "0.000", 0)
	c.RecordRequest("a", "tools/call", 200, 5*time.Millisecond)
	assertLatencySamples(t, getMetrics(t, c), "a", []int{0, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2}, "805.000", 2)
}

func TestLatencyExactBoundariesAndOverflow(t *testing.T) {
	c := New()
	for _, ms := range []int{1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 10000, 11000} {
		c.RecordRequest("a", "tools/call", 200, time.Duration(ms)*time.Millisecond)
	}
	assertLatencySamples(t, getMetrics(t, c), "a", []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, "27941.000", 12)
}

func TestLatencyConcurrentInitializationRecordingAndScraping(t *testing.T) {
	c := New()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 100; i++ {
				c.InitServerLatency("a")
				c.RecordRequest("a", "tools/call", 200, 800*time.Millisecond)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 100; i++ {
			getMetrics(t, c)
		}
	}()
	close(start)
	wg.Wait()
	assertLatencySamples(t, getMetrics(t, c), "a", []int{0, 0, 0, 0, 0, 0, 0, 0, 400, 400, 400, 400}, "320000.000", 400)
}

func TestRecordRequestCountSkipsLatency(t *testing.T) {
	c := New()
	c.RecordRequestCount("a", "GET", 200)
	var b strings.Builder
	rec := httptest.NewRecorder()
	c.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	b.WriteString(rec.Body.String())
	if !strings.Contains(b.String(), `mcpx_requests_total{server="a"`) {
		t.Fatalf("request not counted:\n%s", b.String())
	}
	if strings.Contains(b.String(), `mcpx_request_duration_ms_count{server="a"}`) {
		t.Fatalf("latency observed:\n%s", b.String())
	}
}
