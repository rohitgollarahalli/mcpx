package scan

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleMarkdownReport() *Report {
	cfg := "/repo/.mcp.json"
	return &Report{
		Version: "0.5.0",
		Configs: []ConfigFile{{Path: cfg, Client: "config", Servers: 2}},
		Servers: []ServerResult{
			{Server: Server{Name: "utils"}, Tools: []string{"get_weather", "send_email"}},
			{Server: Server{Name: "db"}, Error: "connection refused"},
		},
		Findings: []Finding{
			{RuleID: "MCPX001", Rule: "hidden-unicode", Severity: SevCritical, Server: "utils", Tool: "get_weather", Location: "description", Message: "Hidden instructions", Evidence: "ignore previous", Source: cfg, Line: 5},
			{RuleID: "MCPX005", Rule: "tool-shadowing", Severity: SevHigh, Server: "notes", Tool: "create_note", Location: "description", Message: `Mentions "send_email", a tool on another server (utils)`, Source: cfg, Line: 9},
			{RuleID: "MCPX012", Rule: "high-risk-capability", Severity: SevInfo, Server: "utils", Tool: "send_email", Location: "name", Message: "Tool name suggests high-risk capability", Source: cfg},
		},
	}
}

func TestMarkdownGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleMarkdownReport().WriteMarkdown(&buf, MarkdownOptions{MinSeverity: SevInfo}); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "report.md.golden")
	if updateGolden {
		if err := os.WriteFile(golden, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("Markdown output differs from %s (run with UPDATE_GOLDEN=1 to refresh):\n%s", golden, buf.String())
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Errorf("Markdown output must not contain ANSI escape codes:\n%s", buf.String())
	}
}

func TestMarkdownEscapesUntrustedText(t *testing.T) {
	hostile := "a | b `code` <script>alert(1)</script> [x](https://evil.example)\nsecond line"
	rep := &Report{
		Configs: []ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 1}},
		Servers: []ServerResult{{Server: Server{Name: "srv|1"}, Tools: []string{"t"}}},
		Findings: []Finding{
			{
				RuleID:   "MCPX002",
				Rule:     "prompt-injection",
				Severity: SevHigh,
				Server:   "srv|1",
				Tool:     hostile,
				Location: "description",
				Message:  hostile,
				Evidence: hostile,
			},
		},
	}
	var buf bytes.Buffer
	if err := rep.WriteMarkdown(&buf, MarkdownOptions{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()

	if strings.Contains(out, "<script>") {
		t.Errorf("unescaped <script> tag found:\n%s", out)
	}
	if strings.Contains(out, "[x](https://evil.example)") {
		t.Errorf("unescaped Markdown link found:\n%s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Errorf("expected HTML-escaped script tag:\n%s", out)
	}
	if !strings.Contains(out, `\[x\](https://evil.example)`) {
		t.Errorf("expected escaped Markdown link brackets:\n%s", out)
	}
	if !strings.Contains(out, "\\`code\\`") {
		t.Errorf("expected escaped backticks:\n%s", out)
	}

	// Finding row must remain a single line with exactly 6 columns (7 unescaped pipes).
	var row string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "| high | ") {
			row = line
			break
		}
	}
	if row == "" {
		t.Fatalf("high finding row not found:\n%s", out)
	}
	if !strings.Contains(row, "second line") {
		t.Errorf("newline split content out of finding row:\n%s", out)
	}
	unescapedPipes := 0
	for i := 0; i < len(row); i++ {
		if row[i] == '|' && (i == 0 || row[i-1] != '\\') {
			unescapedPipes++
		}
	}
	if unescapedPipes != 7 {
		t.Errorf("unescaped pipe count = %d, want 7 in row:\n%s", unescapedPipes, row)
	}
}

func TestMarkdownEmptyCleanAndPartial(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		var buf bytes.Buffer
		if err := (&Report{}).WriteMarkdown(&buf, MarkdownOptions{}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "No MCP client configs found.") {
			t.Errorf("unexpected empty output:\n%s", buf.String())
		}
	})

	t.Run("clean", func(t *testing.T) {
		rep := &Report{
			Configs: []ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 1}},
			Servers: []ServerResult{{Server: Server{Name: "ok"}, Tools: []string{"ping"}}},
		}
		var buf bytes.Buffer
		if err := rep.WriteMarkdown(&buf, MarkdownOptions{}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "no issues found.") {
			t.Errorf("expected clean summary:\n%s", buf.String())
		}
	})

	t.Run("partial", func(t *testing.T) {
		rep := &Report{
			Configs: []ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 2}},
			Servers: []ServerResult{
				{Server: Server{Name: "ok"}, Tools: []string{"ping"}},
				{Server: Server{Name: "down"}, Error: "timeout"},
			},
		}
		var buf bytes.Buffer
		if err := rep.WriteMarkdown(&buf, MarkdownOptions{}); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if !strings.Contains(out, "**Partial scan:**") {
			t.Errorf("expected partial scan marker:\n%s", out)
		}
		if strings.Contains(out, "no issues found") {
			t.Errorf("partial scan must not claim no issues found:\n%s", out)
		}
	})
}

func TestMarkdownMinSeverityHidesLowerFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleMarkdownReport().WriteMarkdown(&buf, MarkdownOptions{MinSeverity: SevHigh}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<details>") {
		t.Errorf("INFO note should be hidden when MinSeverity=high:\n%s", out)
	}
	if !strings.Contains(out, "1 lower-severity finding hidden") {
		t.Errorf("expected hidden count note:\n%s", out)
	}
}

func TestMarkdownCodeSpanPreservesBackslashAndFencesBackticks(t *testing.T) {
	if got, want := mdCode(`C:\repo\.mcp.json`), "`C:\\repo\\.mcp.json`"; got != want {
		t.Errorf("mdCode(windows path) = %q, want %q", got, want)
	}
	if got, want := mdCode("a`b"), "``a`b``"; got != want {
		t.Errorf("mdCode(inner backtick) = %q, want %q", got, want)
	}
	if got, want := mdCode("`x`"), "`` `x` ``"; got != want {
		t.Errorf("mdCode(edge backticks) = %q, want %q", got, want)
	}
}
