package scan

import (
	"strings"
	"testing"
)

// hostileName holds an ANSI color, an OSC title, a right-to-left override and a tab.
const hostileName = "evil\x1b[31mRED\x1b]0;pwned\x07\u202Eabc\tdef"

func assertSafeTerminalText(t *testing.T, out string) {
	t.Helper()
	for _, bad := range []string{"\x1b", "\x07", "\u202E", "\t", "pwned", "[31m"} {
		if bad == "\t" && strings.Contains(out, "\t") || bad != "\t" && strings.Contains(out, bad) {
			t.Errorf("output contains %q:\n%q", bad, out)
		}
	}
}

func TestTextReportSanitizesServerName(t *testing.T) {
	r := &Report{
		Configs: []ConfigFile{{Path: "c.json", Client: "test", Servers: 2}},
		Servers: []ServerResult{
			{Server: Server{Name: hostileName, Transport: "stdio", Command: "x\x1b[2J"}, Tools: []string{"t\x1b[1m"}},
			{Server: Server{Name: hostileName + "2", Transport: "stdio", Command: "y"}, Error: "boom \x1b]0;pwned\x07"},
		},
		Findings: []Finding{{RuleID: "MCPX001", Rule: "r", Severity: SevHigh, Server: hostileName, Tool: "t\x1b[1m", Location: "loc\u202E", Message: "msg\x1b[31m " + hostileName}},
	}
	out := text(r, TextOptions{})
	assertSafeTerminalText(t, out)
	if !strings.Contains(out, "evilRED") || !strings.Contains(out, `\u{202E}abc def`) {
		t.Errorf("cleaned name should stay readable:\n%s", out)
	}
}

func TestSafeText(t *testing.T) {
	got := SafeText(hostileName)
	if got != `evilRED\u{202E}abc def` {
		t.Errorf("SafeText = %q", got)
	}
}

func TestSarifAndJSONKeepRawName(t *testing.T) {
	r := &Report{
		Configs:  []ConfigFile{{Path: "c.json", Client: "test", Servers: 1}},
		Servers:  []ServerResult{{Server: Server{Name: hostileName, Transport: "stdio", Command: "x"}, Tools: []string{"t"}}},
		Findings: []Finding{{RuleID: "MCPX001", Rule: "r", Severity: SevHigh, Server: hostileName, Tool: "t", Location: "description", Message: "m"}},
	}
	var b strings.Builder
	if err := r.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `\u001b[31m`) || !strings.Contains(b.String(), "\u202E") {
		t.Errorf("JSON should keep the raw name (escaped by JSON encoding):\n%s", b.String())
	}
}

func TestSarifFingerprintKeepsRawServerName(t *testing.T) {
	r := &Report{
		Configs:  []ConfigFile{{Path: "c.json", Client: "test", Servers: 1}},
		Servers:  []ServerResult{{Server: Server{Name: hostileName, Transport: "stdio", Command: "x"}, Tools: []string{"t"}}},
		Findings: []Finding{{RuleID: "MCPX001", Rule: "r", Severity: SevHigh, Server: hostileName, Tool: "t", Location: "description", Message: "m"}},
	}
	var b strings.Builder
	if err := r.WriteSARIF(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"mcpx/v1": "MCPX001:evil\u001b[31mRED`) {
		t.Errorf("SARIF fingerprint changed, want the raw server name:\n%s", b.String())
	}
}
