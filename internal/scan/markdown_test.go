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

func checkMarkdownGolden(t *testing.T, rep *Report, fixture string) {
	t.Helper()
	var buf bytes.Buffer
	if err := rep.WriteMarkdown(&buf, MarkdownOptions{MinSeverity: SevInfo}); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", fixture)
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

func TestMarkdownGolden(t *testing.T) {
	t.Run("partial", func(t *testing.T) {
		checkMarkdownGolden(t, sampleMarkdownReport(), "report.md.golden")
	})
	t.Run("clean", func(t *testing.T) {
		rep := &Report{
			Configs: []ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 1}},
			Servers: []ServerResult{{Server: Server{Name: "ok"}, Tools: []string{"ping"}}},
		}
		checkMarkdownGolden(t, rep, "report.clean.md.golden")
	})
	t.Run("empty", func(t *testing.T) {
		checkMarkdownGolden(t, &Report{}, "report.empty.md.golden")
	})
	t.Run("unreadable", func(t *testing.T) {
		rep := &Report{
			Configs: []ConfigFile{{Path: "/repo/broken.json", Client: "config", Servers: -1, Error: "invalid character '}'"}},
		}
		checkMarkdownGolden(t, rep, "report.unreadable.md.golden")
	})
}

func TestMarkdownEscapesUntrustedText(t *testing.T) {
	hostile := strings.Join([]string{
		`a\|b`,
		"`code`",
		"<script>alert(1)</script>",
		"[x](https://evil.example)",
		"https://evil.example/x",
		"http://evil.example",
		"www.evil.example",
		"_www.evil.example",
		"foo@evil.example",
		"@octocat",
		"@org/team",
		"#123",
		"GH-123",
		"owner/repo#1",
		"&lt;script&gt;",
		"&#124;",
		"line1\nline2",
	}, " ")
	rep := &Report{
		Configs: []ConfigFile{{Path: "bad\n`cfg`.json", Client: "config", Servers: -1, Error: "err @octocat <script> #9"}},
		Servers: []ServerResult{
			{Server: Server{Name: "srv|1\x1b[31m\r\n"}, Tools: []string{"t"}},
			{Server: Server{Name: "broken\x1b[0m"}, Error: "dial https://evil.example @team"},
		},
		Findings: []Finding{
			{
				RuleID:   "MCPX002",
				Rule:     "prompt-injection",
				Severity: SevHigh,
				Server:   "srv|1",
				Tool:     hostile,
				Location: "where @bob #12",
				Message:  hostile,
				Evidence: hostile,
			},
			{
				RuleID:   "MCPX002",
				Rule:     "prompt-injection",
				Severity: SevMedium,
				Server:   "srv",
				Location: "config",
				Message:  "server-level finding",
			},
		},
	}
	var buf bytes.Buffer
	if err := rep.WriteMarkdown(&buf, MarkdownOptions{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()

	if strings.Contains(out, "\x1b[") {
		t.Errorf("ANSI escape found in output:\n%s", out)
	}

	// Hostile text contains single backticks, so mdCodeCell must wrap it in a
	// double-backtick span with pipes escaped and newlines flattened.
	wantSpan := "``" + strings.ReplaceAll(strings.ReplaceAll(hostile, "\n", " "), `a\|b`, `a\\\|b`) + "``"
	wantRow := "| high | [prompt-injection](https://rohitgollarahalli.github.io/mcpx/rules/MCPX002/) | `srv\\|1` | " + wantSpan + " | `where @bob #12` | " + wantSpan + " — " + wantSpan + " |"
	if !strings.Contains(out, wantRow) {
		t.Errorf("finding row does not match single-code-span output:\nwant: %s\ngot:\n%s", wantRow, out)
	}

	for _, want := range []string{
		"| medium | [prompt-injection](https://rohitgollarahalli.github.io/mcpx/rules/MCPX002/) | `srv` | - | `config` | `server-level finding` |",
		"Config: ``bad `cfg`.json``",
		"Config could not be read: ``bad `cfg`.json`` (`err @octocat <script> #9`)",
		"Server could not be scanned: `broken` (`dial https://evil.example @team`)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output:\n%s", want, out)
		}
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

func TestMarkdownAgentFilesAndSkippedServers(t *testing.T) {
	rep := &Report{
		Configs: []ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 2}},
		Servers: []ServerResult{
			{Server: Server{Name: "ok"}, Tools: []string{"ping"}},
			{Server: Server{Name: "ignored", Skip: "disabled in config"}},
		},
		AgentFiles: []AgentFile{
			{Path: "CLAUDE.md", Skipped: "permission denied"},
		},
		Findings: []Finding{
			{
				RuleID:   "MCPX002",
				Rule:     "prompt-injection",
				Severity: SevHigh,
				Source:   "AGENTS.md",
				Line:     4,
				Message:  "Ignore prior rules",
			},
		},
	}
	var buf bytes.Buffer
	if err := rep.WriteMarkdown(&buf, MarkdownOptions{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"**Partial scan:**",
		"1 skipped",
		"1 agent instruction file skipped",
		"| high | [prompt-injection](",
		"| agent instruction file | - | `AGENTS.md:4` |",
		"Server skipped: `ignored` (`disabled in config`)",
		"Agent instruction file skipped: `CLAUDE.md` (`permission denied`)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "no issues found") {
		t.Errorf("skipped agent file must not report no issues found:\n%s", out)
	}

	t.Run("no configs with agent finding", func(t *testing.T) {
		agentOnly := &Report{
			AgentFiles: []AgentFile{{Path: "AGENTS.md"}},
			Findings: []Finding{
				{
					RuleID:   "MCPX002",
					Rule:     "prompt-injection",
					Severity: SevHigh,
					Source:   "AGENTS.md",
					Line:     2,
					Message:  "Ignore prior rules",
				},
			},
		}
		var b bytes.Buffer
		if err := agentOnly.WriteMarkdown(&b, MarkdownOptions{}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "No MCP client configs found.") {
			t.Errorf("expected no-configs lead line, got:\n%s", b.String())
		}
	})
}

func TestMarkdownAgentSettingsErrorIsReportedAlongsideFindings(t *testing.T) {
	rep := &Report{
		AgentSettingsFiles: []AgentSettingsFile{{
			Client: "claude",
			Path:   "settings.json",
			Error:  "invalid JSON",
		}},
		Findings: []Finding{{
			RuleID:   "MCPX020",
			Rule:     "risky",
			Severity: SevHigh,
			Source:   "settings.json",
			Message:  "dangerous permission detected",
		}},
	}

	var buf bytes.Buffer
	if err := rep.WriteMarkdown(&buf, MarkdownOptions{}); err != nil {
		t.Fatal(err)
	}

	out := buf.String()
	for _, want := range []string{
		"Partial scan",
		"agent settings file unreadable",
		"invalid JSON",
		"MCPX020",
		"dangerous permission detected",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Markdown output missing %q:\n%s", want, out)
		}
	}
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
	if !strings.Contains(out, "1 lower-severity finding below `--min-severity high` hidden.") {
		t.Errorf("expected hidden count note:\n%s", out)
	}
}

func TestMarkdownCodeSpanPreservesBackslashAndFencesBackticks(t *testing.T) {
	if got, want := mdCode(""), "(none)"; got != want {
		t.Errorf("mdCode(empty) = %q, want %q", got, want)
	}
	if got, want := mdCode(`C:\repo\.mcp.json`), "`C:\\repo\\.mcp.json`"; got != want {
		t.Errorf("mdCode(windows path) = %q, want %q", got, want)
	}
	if got, want := mdCode("a`b"), "``a`b``"; got != want {
		t.Errorf("mdCode(inner backtick) = %q, want %q", got, want)
	}
	if got, want := mdCode("`x`"), "`` `x` ``"; got != want {
		t.Errorf("mdCode(edge backticks) = %q, want %q", got, want)
	}
	if got, want := mdCode("`a"), "`` `a ``"; got != want {
		t.Errorf("mdCode(leading backtick) = %q, want %q", got, want)
	}
	if got, want := mdCode("a`"), "`` a` ``"; got != want {
		t.Errorf("mdCode(trailing backtick) = %q, want %q", got, want)
	}
	if got, want := mdCode("a\nb\rc\x1b[31md"), "`a b cd`"; got != want {
		t.Errorf("mdCode(control chars) = %q, want %q", got, want)
	}
}
