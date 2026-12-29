package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	suggestAudit  = "../../internal/suggest/testdata/audit.jsonl"
	suggestConfig = "../../internal/suggest/testdata/mcpx.yaml"
)

func runSuggestFixed(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	old := suggestNow
	suggestNow = func() time.Time { return time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC) }
	defer func() { suggestNow = old }()
	var out, errb bytes.Buffer
	code := runSuggest(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestSuggestReport(t *testing.T) {
	code, out, errs := runSuggestFixed(t, "--audit", suggestAudit, "--config", suggestConfig)
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, errs)
	}
	for _, want := range []string{
		"read_file", "delete_file",
		"4 line(s) skipped",
		"Listed in allow_tools but never called",
		"write_file", "create_issue",
		"allow_tools:",
		"  # server: fs",
		`    - "list_dir"`,
		`    - "read_file"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "old_tool") {
		t.Errorf("tool outside window shown:\n%s", out)
	}
	if strings.Contains(out, `    - "delete_file"`) {
		t.Errorf("denied-only tool suggested:\n%s", out)
	}
}

func TestSuggestWithoutConfig(t *testing.T) {
	code, out, _ := runSuggestFixed(t, "--audit", suggestAudit)
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	if strings.Contains(out, "never called") {
		t.Errorf("unused section printed without --config:\n%s", out)
	}
}

func TestSuggestSinceNarrowsWindow(t *testing.T) {
	_, out, _ := runSuggestFixed(t, "--audit", suggestAudit, "--since", "6d")
	// 6d before 12-18 is 12-12 00:00: only the half line (skipped) is that new.
	if strings.Contains(out, "read_file") {
		t.Errorf("window not applied:\n%s", out)
	}
}

func TestSuggestErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.jsonl")
	cases := map[string][]string{
		"no audit":   {},
		"bad since":  {"--audit", suggestAudit, "--since", "soon"},
		"no file":    {"--audit", missing},
		"bad config": {"--audit", suggestAudit, "--config", missing},
		"extra arg":  {"--audit", suggestAudit, "stray"},
	}
	for name, args := range cases {
		code, _, errs := runSuggestFixed(t, args...)
		if code != 2 || !strings.Contains(errs, "mcpx suggest") {
			t.Errorf("%s: code %d stderr %q", name, code, errs)
		}
	}
}

func TestSuggestNeverWritesConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "mcpx.yaml")
	data, _ := os.ReadFile(suggestConfig)
	if err := os.WriteFile(cfg, data, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(cfg)
	runSuggestFixed(t, "--audit", suggestAudit, "--config", cfg)
	after, _ := os.Stat(cfg)
	got, _ := os.ReadFile(cfg)
	if !bytes.Equal(got, data) || !before.ModTime().Equal(after.ModTime()) {
		t.Error("config was modified")
	}
}

func TestSuggestDispatch(t *testing.T) {
	var out, errb bytes.Buffer
	handled, code := dispatchCommand([]string{"suggest", "-h"}, &out, &errb, writeUsage)
	if !handled || code != 0 || !strings.Contains(errb.String(), "Usage: mcpx suggest") {
		t.Errorf("handled=%v code=%d stderr=%q", handled, code, errb.String())
	}
	out.Reset()
	errb.Reset()
	handled, code = dispatchCommand([]string{"help", "suggest"}, &out, &errb, writeUsage)
	if !handled || code != 0 || !strings.Contains(errb.String(), "Usage: mcpx suggest") {
		t.Errorf("help suggest: handled=%v code=%d", handled, code)
	}
}

func TestSuggestConfigNeedsNoNetworkOrSecrets(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(cfg, []byte("servers:\n  - name: fs\n    url: http://127.0.0.1:1\n    openapi:\n      spec: http://127.0.0.1:1/spec.json\n    headers:\n      Authorization: ${env:MCPX_SUGGEST_UNSET_VAR}\n    policy:\n      allow_tools: [read_file, never_called]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runSuggestFixed(t, "--audit", suggestAudit, "--config", cfg)
	if code != 0 || !strings.Contains(out, "fs: never_called") {
		t.Fatalf("code %d err %q out %s", code, errs, out)
	}
}

func TestSuggestFailedOnlyAndUnsafe(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.jsonl")
	log := `{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"broken","allowed":true,"status_code":500}
{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"good","allowed":true,"status_code":200}
{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"a\nb","allowed":true}
{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"a #b","allowed":true}
`
	if err := os.WriteFile(a, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, _ := runSuggestFixed(t, "--audit", a)
	for _, want := range []string{`    - "good"`, `    - "a #b"`, "Only failed calls, not suggested:\n  s: broken", "Skipped: unsafe tool name", `s: "a\nb"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, `- "broken"`) || strings.Contains(out, "a\nb") {
		t.Errorf("bad suggestion:\n%s", out)
	}
}

func TestSuggestEscapesFormatCharsAndTruncated(t *testing.T) {
	a := filepath.Join(t.TempDir(), "a.jsonl")
	log := `{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"x\u202ey","allowed":true}
{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"` + strings.Repeat("a", 125) + `...","allowed":true}
`
	if err := os.WriteFile(a, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, _ := runSuggestFixed(t, "--audit", a)
	if strings.ContainsRune(out, rune(0x202e)) || !strings.Contains(out, `\u202e`) || !strings.Contains(out, "truncated in the audit log") {
		t.Errorf("output:\n%s", out)
	}
}
