package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func infoReport(servers map[string][]string) *Report {
	r := &Report{Configs: []ConfigFile{{Path: "c.json", Client: "test", Servers: len(servers)}}}
	for name, tools := range servers {
		r.Servers = append(r.Servers, ServerResult{Server: Server{Name: name, Transport: "stdio", Command: "x"}, Tools: tools})
		for _, tl := range tools {
			r.Findings = append(r.Findings, Finding{RuleID: "MCPX012", Rule: "high-risk-capability", Severity: SevInfo, Server: name, Tool: tl, Location: "annotations.destructiveHint", Message: "Server marks this tool as able to change state"})
		}
	}
	return r
}

func text(r *Report, o TextOptions) string {
	var b bytes.Buffer
	r.WriteText(&b, o)
	return b.String()
}

func TestInfoOnlyServerIsNotNoIssuesAndIsFolded(t *testing.T) {
	var tools []string
	for i := 0; i < 18; i++ {
		tools = append(tools, fmt.Sprintf("browser_t%02d", i))
	}
	out := text(infoReport(map[string][]string{"playwright": tools}), TextOptions{})
	if strings.Contains(out, "no issues") {
		t.Errorf("INFO findings listed under a 'no issues' claim:\n%s", out)
	}
	if !strings.Contains(out, "no warnings") || !strings.Contains(out, "18 notes") {
		t.Errorf("status should say no warnings and count the notes:\n%s", out)
	}
	if n := strings.Count(strings.Split(out, "Rule pages")[0], "high-risk-capability"); n != 1 {
		t.Errorf("want one folded line, got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "18 tools: browser_t00, browser_t01, browser_t02, browser_t03, browser_t04, +13 more") {
		t.Errorf("folded line missing tool list:\n%s", out)
	}
	if !strings.Contains(out, "no warnings, 18 info notes") {
		t.Errorf("summary wording:\n%s", out)
	}
}

func TestVerboseListsEveryInfoFinding(t *testing.T) {
	out := text(infoReport(map[string][]string{"s": {"a", "b", "c"}}), TextOptions{Verbose: true})
	if n := strings.Count(strings.Split(out, "Rule pages")[0], "high-risk-capability"); n != 3 {
		t.Errorf("want 3 lines in verbose mode, got %d:\n%s", n, out)
	}
}

func TestIssue310FindingsAcrossReportFormats(t *testing.T) {
	r := &Report{
		Version: "0.5.0",
		Configs: []ConfigFile{{Path: "/repo/mcp.json", Client: "test", Servers: 1}},
		Servers: []ServerResult{{Server: Server{Name: "srv", Transport: "stdio", Command: "server"}, Tools: []string{"deleteFile", "schema", "lookup"}}},
		Findings: []Finding{
			{RuleID: "MCPX016", Rule: "read-only-hint-mismatch", Severity: SevMedium, Server: "srv", Tool: "deleteFile", Location: "annotations.readOnlyHint", Message: "readOnlyHint conflicts with tool name", Source: "/repo/mcp.json", Line: 3},
			{RuleID: "MCPX017", Rule: "invalid-input-schema-root", Severity: SevLow, Server: "srv", Tool: "schema", Location: "inputSchema.anyOf", Message: "root anyOf without object type", Source: "/repo/mcp.json", Line: 3},
			{RuleID: "MCPX018", Rule: "missing-tool-annotations", Severity: SevInfo, Server: "srv", Tool: "lookup", Location: "annotations", Message: "no annotations", Source: "/repo/mcp.json", Line: 3},
		},
	}

	textOut := text(r, TextOptions{})
	for _, id := range []string{
		"read-only-hint-mismatch",
		"invalid-input-schema-root",
	} {
		if !strings.Contains(textOut, id) {
			t.Errorf("text output missing %s:\n%s", id, textOut)
		}
	}

	verboseOut := text(r, TextOptions{Verbose: true})
	if !strings.Contains(verboseOut, "missing-tool-annotations") {
		t.Errorf("verbose output missing missing-tool-annotations:\n%s", verboseOut)
	}
	var jsonOut bytes.Buffer
	if err := r.WriteJSON(&jsonOut); err != nil {
		t.Fatal(err)
	}
	var jsonDoc struct {
		Findings []struct {
			Severity string `json:"severity"`
		} `json:"findings"`
		Summary struct {
			Findings map[string]int `json:"findings"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(jsonOut.Bytes(), &jsonDoc); err != nil {
		t.Fatal(err)
	}
	jsonSeverityCounts := map[string]int{}
	for _, finding := range jsonDoc.Findings {
		jsonSeverityCounts[finding.Severity]++
	}
	if len(jsonDoc.Findings) != 3 || jsonSeverityCounts["medium"] != 1 || jsonSeverityCounts["low"] != 1 || jsonSeverityCounts["info"] != 1 ||
		jsonDoc.Summary.Findings["medium"] != 1 || jsonDoc.Summary.Findings["low"] != 1 || jsonDoc.Summary.Findings["info"] != 1 {
		t.Errorf("JSON findings/severities/summary = %+v / %+v / %+v", jsonDoc.Findings, jsonSeverityCounts, jsonDoc.Summary.Findings)
	}

	var sarifOut bytes.Buffer
	if err := r.WriteSARIFRoot(&sarifOut, "/repo"); err != nil {
		t.Fatal(err)
	}
	var sarifDoc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifOut.Bytes(), &sarifDoc); err != nil {
		t.Fatal(err)
	}
	if len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) != 3 {
		t.Fatalf("SARIF runs/results = %+v", sarifDoc.Runs)
	}
	ruleIDs := map[string]bool{}
	for _, rule := range sarifDoc.Runs[0].Tool.Driver.Rules {
		ruleIDs[rule.ID] = true
	}
	resultIDs := map[string]bool{}
	for _, result := range sarifDoc.Runs[0].Results {
		resultIDs[result.RuleID] = true
	}
	for _, id := range []string{"MCPX016", "MCPX017", "MCPX018"} {
		if !ruleIDs[id] || !resultIDs[id] {
			t.Errorf("SARIF rule/result missing %s (rules=%v results=%v)", id, ruleIDs, resultIDs)
		}
	}
}

func TestCleanServerStillSaysNoIssues(t *testing.T) {
	r := &Report{Configs: []ConfigFile{{Path: "c.json", Servers: 1}}, Servers: []ServerResult{{Server: Server{Name: "s", Transport: "stdio"}, Tools: []string{"a"}}}}
	out := text(r, TextOptions{})
	if !strings.Contains(out, "✓ no issues") || !strings.Contains(out, "no issues found") {
		t.Errorf("clean report:\n%s", out)
	}
}

func TestFoldingNeverHidesHigherSeverity(t *testing.T) {
	r := infoReport(map[string][]string{"s": {"delete_file"}})
	r.Findings = append(r.Findings, Finding{RuleID: "MCPX001", Rule: "hidden-unicode", Severity: SevCritical, Server: "s", Tool: "x", Location: "description", Message: "hidden"})
	r.Findings = append(r.Findings, Finding{RuleID: "MCPX011", Rule: "oversized-description", Severity: SevLow, Server: "s", Tool: "x", Location: "description", Message: "big"})
	out := text(r, TextOptions{})
	for _, want := range []string{"hidden-unicode", "oversized-description", "1 critical, 1 low, 1 info", "1 tool: delete_file"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "no warnings") {
		t.Errorf("a critical finding must not read as 'no warnings':\n%s", out)
	}
}

func TestMinSeverityStillHidesInfo(t *testing.T) {
	out := text(infoReport(map[string][]string{"s": {"a"}}), TextOptions{MinSeverity: SevLow})
	if strings.Contains(out, "high-risk-capability") || !strings.Contains(out, "hidden") {
		t.Errorf("min-severity low should hide INFO:\n%s", out)
	}
}

func TestMinSeverityHidesNoteCountOnStatusLine(t *testing.T) {
	out := text(infoReport(map[string][]string{"s": {"a", "b"}}), TextOptions{MinSeverity: SevLow})
	if strings.Contains(out, "2 notes") {
		t.Errorf("notes advertised but hidden:\n%s", out)
	}
}

func failedReport(failOnly bool) *Report {
	r := &Report{Configs: []ConfigFile{{Path: "c.json", Client: "test", Servers: 2}}}
	if !failOnly {
		r = infoReport(map[string][]string{"good": {"a", "b"}})
		r.Configs[0].Servers = 2
	}
	r.Servers = append(r.Servers, ServerResult{Server: Server{Name: "bad", Transport: "stdio", Command: "x"}, Error: "start: exit status 1"})
	return r
}

func TestSummaryAdmitsFailedServer(t *testing.T) {
	out := text(failedReport(false), TextOptions{})
	for _, want := range []string{"1 of 2 servers could not be scanned", "2 tools inspected in the rest", "no warnings, 2 info notes"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "no issues found") {
		t.Errorf("green wording with a failed server:\n%s", out)
	}
	if strings.Contains(out, "inspected — no warnings") {
		t.Errorf("old summary wording:\n%s", out)
	}
}

func TestSummaryOnlyFailingServer(t *testing.T) {
	out := text(failedReport(true), TextOptions{})
	if !strings.Contains(out, "1 of 1 server could not be scanned — no tools were inspected") || strings.Contains(out, "no issues found") || strings.Contains(out, "the rest") {
		t.Errorf("summary:\n%s", out)
	}
}

func TestSummaryFailedServerWithFindingsAndMinSeverity(t *testing.T) {
	r := failedReport(false)
	r.Findings = append(r.Findings, Finding{RuleID: "X", Rule: "x", Severity: SevHigh, Server: "good", Tool: "a", Message: "m"})
	out := text(r, TextOptions{MinSeverity: SevHigh})
	if !strings.Contains(out, "1 of 2 servers could not be scanned") || !strings.Contains(out, "1 high") {
		t.Errorf("summary:\n%s", out)
	}
	// Info-only plus --min-severity must still say a server failed.
	out = text(failedReport(false), TextOptions{MinSeverity: SevHigh})
	if !strings.Contains(out, "could not be scanned") || strings.Contains(out, "no issues found") {
		t.Errorf("summary:\n%s", out)
	}
}

func TestSummarySkippedServerIsNotFailed(t *testing.T) {
	r := infoReport(map[string][]string{"good": {"a"}})
	r.Servers = append(r.Servers, ServerResult{Server: Server{Name: "sk", Transport: "http", Skip: "remote"}, Error: "x"})
	if out := text(r, TextOptions{}); strings.Contains(out, "could not be scanned") {
		t.Errorf("skipped server counted as failed:\n%s", out)
	}
}

func TestSummaryFailedServerWithColor(t *testing.T) {
	out := text(failedReport(false), TextOptions{Color: true})
	if !strings.Contains(out, "1 of 2 servers could not be scanned") || strings.Contains(out, "\x1b[32mno") || !strings.Contains(out, "\x1b[31m1 of 2 servers could not be scanned") {
		t.Errorf("summary:\n%s", out)
	}
}

func TestSummaryNeverGreenWhenNothingChecked(t *testing.T) {
	cases := map[string]*Report{
		"skipped only": {Configs: []ConfigFile{{Path: "c", Servers: 1}}, Servers: []ServerResult{{Server: Server{Name: "s", Skip: "no command"}, Error: "skipped"}}},
		"no servers":   {Configs: []ConfigFile{{Path: "c", Servers: 0}}},
		"zero tools":   {Configs: []ConfigFile{{Path: "c", Servers: 1}}, Servers: []ServerResult{{Server: Server{Name: "s", Transport: "stdio"}}}},
	}
	for name, r := range cases {
		out := text(r, TextOptions{})
		if strings.Contains(out, "no issues found") || !strings.Contains(out, "no tools were inspected") {
			t.Errorf("%s:\n%s", name, out)
		}
	}
}

func TestSummarySkippedAndUnreadableAreNotGreen(t *testing.T) {
	r := infoReport(map[string][]string{"good": {"a"}})
	r.Servers = append(r.Servers, ServerResult{Server: Server{Name: "sk", Skip: "no command"}, Error: "skipped"})
	r.Configs = append(r.Configs, ConfigFile{Path: "bad.json", Servers: -1})
	out := text(r, TextOptions{})
	if !strings.Contains(out, "1 skipped, 1 config file unreadable") || strings.Contains(out, "no issues found") {
		t.Errorf("summary:\n%s", out)
	}
}

func TestSummaryPartialServerToolsNotCountedInRest(t *testing.T) {
	r := infoReport(map[string][]string{"good": {"a"}})
	r.Servers = append(r.Servers, ServerResult{Server: Server{Name: "part", Transport: "stdio"}, Tools: []string{"x", "y", "z"}, Error: "page 2 failed"})
	out := text(r, TextOptions{})
	if !strings.Contains(out, "1 of 2 servers could not be scanned — 1 tool inspected in the rest") {
		t.Errorf("summary:\n%s", out)
	}
}

func TestNextHintChainsWithSemicolonNotAndAnd(t *testing.T) {
	// A high finding (Worst >= SevMedium) prints the next-step hint.
	r := infoReport(map[string][]string{"s": {"a"}})
	r.Findings = append(r.Findings, Finding{RuleID: "MCPX001", Rule: "hidden-unicode", Severity: SevHigh, Server: "s", Tool: "a", Location: "description", Message: "hidden"})
	out := text(r, TextOptions{})
	if !strings.Contains(out, "; mcpx -c mcpx.yaml") {
		t.Errorf("hint should chain with ; so the gateway starts even when scan exits 1:\n%s", out)
	}
	if strings.Contains(out, "&&") {
		t.Errorf("hint must not use && (exit 1 on findings would stop the chain):\n%s", out)
	}
}

func TestNextHintAlsoPrintsForInfoOnly(t *testing.T) {
	// c[SevInfo] > 0 alone also triggers the hint, even without a medium+ finding.
	out := text(infoReport(map[string][]string{"s": {"a"}}), TextOptions{})
	if !strings.Contains(out, "; mcpx -c mcpx.yaml") {
		t.Errorf("info-only report should still print the next-step hint:\n%s", out)
	}
}

func TestRulePagesListEachShownRuleOnce(t *testing.T) {
	r := infoReport(map[string][]string{"s": {"a", "b"}})
	link := "https://rohitgollarahalli.github.io/mcpx/rules/MCPX012/"
	if n := strings.Count(text(r, TextOptions{}), link); n != 1 {
		t.Errorf("want the link once, got %d", n)
	}
	if strings.Contains(text(r, TextOptions{MinSeverity: SevHigh}), "Rule pages") {
		t.Error("hidden findings should not be linked")
	}
}

func TestRulePagesListOnlyShownRulesInIDOrder(t *testing.T) {
	r := &Report{
		Configs: []ConfigFile{{Path: "c.json", Client: "test", Servers: 1}},
		Servers: []ServerResult{{Server: Server{Name: "s"}}},
		// Listed out of ID order on purpose.
		Findings: []Finding{
			{RuleID: "MCPX012", Severity: SevInfo, Server: "s"},
			{RuleID: "MCPX002", Severity: SevHigh, Server: "s"},
			{RuleID: "MCPX001", Severity: SevCritical, Server: "s"},
		},
	}
	base := "https://rohitgollarahalli.github.io/mcpx/rules/"
	unicode := "  hidden-unicode         " + base + "MCPX001/\n"
	injection := "  prompt-injection       " + base + "MCPX002/\n"
	risky := "  high-risk-capability   " + base + "MCPX012/\n"

	// The blank line and "Summary" show that nothing else follows in the list.
	want := "Rule pages\n" + unicode + injection + risky + "\nSummary"
	if out := text(r, TextOptions{}); !strings.Contains(out, want) {
		t.Errorf("want this block:\n%s\ngot:\n%s", want, out)
	}

	// MCPX012 is only info, so --min-severity high leaves it out.
	want = "Rule pages\n" + unicode + injection + "\nSummary"
	if out := text(r, TextOptions{MinSeverity: SevHigh}); !strings.Contains(out, want) {
		t.Errorf("want this block:\n%s\ngot:\n%s", want, out)
	}
}

func TestAgentSettingsOnlyOmitsMCPNextHint(t *testing.T) {
	r := &Report{
		AgentSettingsFiles: []AgentSettingsFile{{Client: "claude", Path: "settings.json"}},
		Findings:           []Finding{{RuleID: "MCPX020", Rule: "risky", Severity: SevHigh, Source: "settings.json"}},
	}
	out := text(r, TextOptions{})
	if strings.Contains(out, "Next:") || strings.Contains(out, "Configs") || strings.Contains(out, "Servers") {
		t.Errorf("agent-only report contains MCP sections or hint:\n%s", out)
	}
	if !strings.Contains(out, "Agent settings") {
		t.Errorf("missing agent settings section:\n%s", out)
	}
}
