package metrics

import (
	"fmt"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const alertsPath = "../../deploy/prometheus/alerts.yml"

// These patterns cover the metric selectors and equality matchers used by the
// bundled rules. Other matcher operators fail explicitly rather than being
// silently ignored. Full PromQL validation remains the job of promtool.
var alertSelectorRE = regexp.MustCompile(`\b(mcpx_[a-zA-Z0-9_]+|up)\b(?:\s*\{((?:[^"{}]|"(?:\\.|[^"\\])*")*)\})?`)
var alertLabelRE = regexp.MustCompile(`^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*("(?:\\.|[^"\\])*")\s*(?:,|$)`)

// TestPrometheusAlertMetricsExist checks that each selector matches a series
// from the collector, including its labels and the configured scrape job.
func TestPrometheusAlertMetricsExist(t *testing.T) {
	raw, err := os.ReadFile(alertsPath)
	if err != nil {
		t.Fatalf("read alerts: %v", err)
	}
	var alerts struct {
		Groups []struct {
			Rules []struct {
				Alert string `yaml:"alert"`
				Expr  string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(raw, &alerts); err != nil {
		t.Fatalf("alerts file is not valid YAML: %v", err)
	}

	raw, err = os.ReadFile("../../deploy/prometheus/prometheus.yml")
	if err != nil {
		t.Fatalf("read Prometheus config: %v", err)
	}
	var config struct {
		ScrapeConfigs []struct {
			JobName string `yaml:"job_name"`
		} `yaml:"scrape_configs"`
	}
	if err := yaml.Unmarshal(raw, &config); err != nil {
		t.Fatalf("parse Prometheus config: %v", err)
	}
	if len(config.ScrapeConfigs) == 0 {
		t.Fatal("no scrape jobs found in Prometheus config")
	}
	var jobs []string
	for _, scrape := range config.ScrapeConfigs {
		if scrape.JobName == "" {
			t.Fatal("scrape job has no job_name")
		}
		jobs = append(jobs, scrape.JobName)
	}
	exposed := alertSeries(t, jobs)
	ruleCount, referenceCount := 0, 0
	for _, group := range alerts.Groups {
		for _, rule := range group.Rules {
			ruleCount++
			t.Run(rule.Alert, func(t *testing.T) {
				if strings.TrimSpace(rule.Expr) == "" {
					t.Fatal("alert has no PromQL expression")
				}
				referenceCount += len(alertSelectorRE.FindAllString(rule.Expr, -1))
				for _, err := range alertSelectorErrors(rule.Expr, exposed) {
					t.Error(err)
				}
			})
		}
	}
	if ruleCount == 0 {
		t.Fatal("no alert rules found")
	}
	if referenceCount == 0 {
		t.Fatal("no metric selectors found in alert expressions")
	}
}

// alertSeries simulates scraping the collector under each configured job.
// Prometheus supplies both the job label and the up metric itself.
func alertSeries(t *testing.T, jobs []string) map[string][]map[string]string {
	t.Helper()
	rec := httptest.NewRecorder()
	populatedCollector().Handler()(rec, httptest.NewRequest("GET", "/metrics", nil))
	series := make(map[string][]map[string]string)
	for _, job := range jobs {
		series["up"] = append(series["up"], map[string]string{"job": job})
		for _, line := range strings.Split(rec.Body.String(), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			name, _, _ := strings.Cut(line, " ")
			labels := map[string]string{}
			if start := strings.IndexByte(line, '{'); start >= 0 {
				name = line[:start]
				end := strings.LastIndexByte(line, '}')
				if end <= start {
					t.Fatalf("invalid sample: %s", line)
				}
				var err error
				labels, err = alertLabels(line[start+1 : end])
				if err != nil {
					t.Fatalf("parse sample %q: %v", line, err)
				}
			}
			labels["job"] = job
			series[name] = append(series[name], labels)
		}
	}
	return series
}

func alertLabels(input string) (map[string]string, error) {
	labels := make(map[string]string)
	for strings.TrimSpace(input) != "" {
		match := alertLabelRE.FindStringSubmatch(input)
		if match == nil {
			return nil, fmt.Errorf("expected an equality matcher near %q", input)
		}
		value, err := strconv.Unquote(match[2])
		if err != nil {
			return nil, err
		}
		if _, exists := labels[match[1]]; exists {
			return nil, fmt.Errorf("duplicate label %q", match[1])
		}
		labels[match[1]] = value
		input = input[len(match[0]):]
	}
	return labels, nil
}

func alertSelectorErrors(expr string, series map[string][]map[string]string) []error {
	var errors []error
	for _, selector := range alertSelectorRE.FindAllStringSubmatch(expr, -1) {
		matchers, err := alertLabels(selector[2])
		if err != nil {
			errors = append(errors, fmt.Errorf("selector %s: %w", selector[0], err))
			continue
		}
		matched := false
		for _, labels := range series[selector[1]] {
			matches := true
			for name, value := range matchers {
				actual, exists := labels[name]
				if !exists || actual != value {
					matches = false
					break
				}
			}
			if matches {
				matched = true
				break
			}
		}
		if !matched {
			errors = append(errors, fmt.Errorf("selector %s matches no collector series with the configured scrape job", selector[0]))
		}
	}
	return errors
}

func TestAlertSelectorValidation(t *testing.T) {
	series := alertSeries(t, []string{"mcpx"})
	for _, tc := range []struct {
		name    string
		expr    string
		wantErr bool
	}{
		{"valid request", `mcpx_requests_total{job="mcpx",status_code="5xx"}`, false},
		{"valid denial", `mcpx_tool_calls_total{job="mcpx",decision="deny"}`, false},
		{"valid unlabelled counter", `mcpx_auth_failures_total{job="mcpx"}`, false},
		{"valid scrape metric", `up{job="mcpx"}`, false},
		{"bare metric", `mcpx_requests_total`, false},
		{"unknown metric", `mcpx_request_total{job="mcpx"}`, true},
		{"wrong status label", `mcpx_requests_total{status="5xx"}`, true},
		{"wrong status value", `mcpx_requests_total{status_code="500"}`, true},
		{"wrong decision label", `mcpx_tool_calls_total{outcome="deny"}`, true},
		{"wrong job", `mcpx_requests_total{job="gateway"}`, true},
		{"wrong scrape metric job", `up{job="gateway"}`, true},
		{"impossible combination", `mcpx_tool_calls_total{tool="read_file",decision="deny"}`, true},
		{"unsupported matcher", `mcpx_requests_total{status_code=~"5.*"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errors := alertSelectorErrors(tc.expr, series)
			if gotErr := len(errors) > 0; gotErr != tc.wantErr {
				t.Fatalf("selector errors = %v, want error: %v", errors, tc.wantErr)
			}
		})
	}
	// Changing the config job must invalidate the old job matcher too.
	if errors := alertSelectorErrors(`up{job="mcpx"}`, alertSeries(t, []string{"gateway"})); len(errors) == 0 {
		t.Error("old job matcher accepted after changing the configured job")
	}
}

// TestBreakerOpenAlertSpansCooldown pins the #286 follow-up: the gauge reads 2
// between a breaker's cooldown and the next failed probe, so the shipped
// McpxBackendBreakerOpen rule must take the minimum over a window longer than
// the default 30s cooldown, or a down backend with steady traffic never fires.
func TestBreakerOpenAlertSpansCooldown(t *testing.T) {
	raw, err := os.ReadFile(alertsPath)
	if err != nil {
		t.Fatalf("read alerts: %v", err)
	}
	var alerts struct {
		Groups []struct {
			Rules []struct {
				Alert string `yaml:"alert"`
				Expr  string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(raw, &alerts); err != nil {
		t.Fatalf("alerts file is not valid YAML: %v", err)
	}
	re := regexp.MustCompile(`^min_over_time\(mcpx_breaker_state\{[^}]*\}\[([0-9]+[smh])\]\)\s*==\s*1$`)
	for _, group := range alerts.Groups {
		for _, rule := range group.Rules {
			if rule.Alert != "McpxBackendBreakerOpen" {
				continue
			}
			m := re.FindStringSubmatch(strings.TrimSpace(rule.Expr))
			if m == nil {
				t.Fatalf("McpxBackendBreakerOpen expr = %q, want min_over_time(mcpx_breaker_state{...}[window]) == 1", rule.Expr)
			}
			window, err := time.ParseDuration(m[1])
			if err != nil {
				t.Fatalf("window %q: %v", m[1], err)
			}
			if window <= 30*time.Second {
				t.Errorf("window %s must be longer than the default 30s breaker cooldown", window)
			}
			return
		}
	}
	t.Fatal("McpxBackendBreakerOpen rule not found")
}
