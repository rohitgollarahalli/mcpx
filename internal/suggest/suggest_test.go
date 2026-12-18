package suggest

import (
	"encoding/json"
	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"sort"

	"gopkg.in/yaml.v3"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

func load(t *testing.T) *Report {
	t.Helper()
	f, err := os.Open("testdata/audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := Analyze(f, now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(t *testing.T, r *Report, server, tool string) ToolStat {
	t.Helper()
	for _, s := range r.Tools {
		if s.Server == server && s.Tool == tool {
			return s
		}
	}
	t.Fatalf("no stat for %s/%s in %+v", server, tool, r.Tools)
	return ToolStat{}
}

func TestAnalyzeCounts(t *testing.T) {
	r := load(t)
	rf := find(t, r, "fs", "read_file")
	if rf.Calls != 3 || rf.Errors != 1 || rf.Denied != 0 {
		t.Errorf("read_file = %+v", rf)
	}
	del := find(t, r, "fs", "delete_file")
	if del.Calls != 1 || del.Denied != 1 || del.Errors != 0 {
		t.Errorf("delete_file (denied 403 must not also count as an error) = %+v", del)
	}
	if s := find(t, r, "gh", "search"); s.Calls != 2 {
		t.Errorf("search = %+v (timestamp key must be accepted)", s)
	}
	for _, s := range r.Tools {
		if s.Tool == "old_tool" {
			t.Error("entry outside the window was counted")
		}
	}
	if len(r.Tools) != 4 {
		t.Errorf("want 4 tools, got %+v", r.Tools)
	}
}

func TestAnalyzeSkipped(t *testing.T) {
	r := load(t)
	// not json, bad time, truncated line, unterminated last line
	if r.Skipped != 4 {
		t.Errorf("Skipped = %d, want 4", r.Skipped)
	}
}

func TestRanking(t *testing.T) {
	r := load(t)
	if r.Tools[0].Tool != "read_file" {
		t.Errorf("first = %+v", r.Tools[0])
	}
	if r.Tools[1].Tool != "search" {
		t.Errorf("second = %+v", r.Tools[1])
	}
}

func TestErrorRate(t *testing.T) {
	if got := (ToolStat{Calls: 4, Errors: 1}).ErrorRate(); got != 0.25 {
		t.Errorf("rate = %v", got)
	}
	if got := (ToolStat{}).ErrorRate(); got != 0 {
		t.Errorf("zero calls rate = %v", got)
	}
}

func TestAllowSuggestions(t *testing.T) {
	r := load(t)
	got := r.Allow()
	want := map[string][]string{
		"fs": {"list_dir", "read_file"}, // delete_file was only ever denied
		"gh": {"search"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Allow() = %v, want %v", got, want)
	}
}

func TestUnused(t *testing.T) {
	r := load(t)
	got := r.Unused(map[string][]string{
		"fs":   {"read_file", "list_dir", "write_file"},
		"gh":   {"search", "create_issue"},
		"gone": {"a"},
	})
	want := map[string][]string{"fs": {"write_file"}, "gh": {"create_issue"}, "gone": {"a"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Unused = %v", got)
	}
}

func TestParseSince(t *testing.T) {
	cases := map[string]time.Duration{
		"30d":   30 * 24 * time.Hour,
		"1d":    24 * time.Hour,
		"36h":   36 * time.Hour,
		"90m":   90 * time.Minute,
		"1h30m": 90 * time.Minute,
	}
	for in, want := range cases {
		got, err := ParseSince(in)
		if err != nil || got != want {
			t.Errorf("ParseSince(%q) = %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0d", "-1d", "d", "abc", "1.5d", "0s"} {
		if _, err := ParseSince(bad); err == nil {
			t.Errorf("ParseSince(%q) accepted", bad)
		}
	}
}

func TestLongLineIsSkippedNotFatal(t *testing.T) {
	long := strings.Repeat("x", 3<<20)
	in := long + "\n" + `{"time":"2026-12-12T00:00:00Z","server":"a","method":"tools/call","allowed":true,"tool":"t"}` + "\n"
	r, err := Analyze(strings.NewReader(in), now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	if r.Skipped != 1 || len(r.Tools) != 1 {
		t.Errorf("%+v", r)
	}
}

func analyzeLines(t *testing.T, lines ...string) *Report {
	t.Helper()
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })
	r, err := Analyze(strings.NewReader(strings.Join(lines, "\n")+"\n"), now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFutureAndEmptyServerSkipped(t *testing.T) {
	r := analyzeLines(t,
		`{"time":"2026-12-17T00:00:00Z","server":"fs","method":"tools/call","tool":"ok","allowed":true}`,
		`{"time":"2026-12-18T00:04:00Z","server":"fs","method":"tools/call","tool":"skew","allowed":true}`,
		`{"time":"2026-12-18T00:06:00Z","server":"fs","method":"tools/call","tool":"future","allowed":true}`,
		`{"time":"2027-12-18T00:00:00Z","server":"fs","method":"tools/call","tool":"future2","allowed":true}`,
		`{"time":"2026-12-17T00:00:00Z","server":"","method":"tools/call","tool":"noserver","allowed":true}`,
	)
	if r.InWindow != 2 || r.Skipped != 3 || r.Future != 2 {
		t.Errorf("InWindow=%d Skipped=%d Future=%d, want 2/3/2: %+v", r.InWindow, r.Skipped, r.Future, r.Tools)
	}
}

func TestSuggestedYAMLRoundTrips(t *testing.T) {
	names := []string{"*", "- dash", "a #b", "x: y", "true", "123", "null", "", `q"uote`, `back\slash`, "é世界", "'single'", "~", "{a}", "[b]", "&anchor", "!tag", "@at", "%pct", "a b"}
	var lines []string
	for _, n := range names {
		if n == "" {
			continue
		}
		b, _ := json.Marshal(n)
		lines = append(lines, `{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":`+string(b)+`,"allowed":true}`)
	}
	r := analyzeLines(t, lines...)
	var sb strings.Builder
	sb.WriteString("allow_tools:\n")
	for _, n := range r.Allow()["s"] {
		sb.WriteString("  - " + QuoteYAML(n) + "\n")
	}
	var got struct {
		AllowTools []string `yaml:"allow_tools"`
	}
	if err := yaml.Unmarshal([]byte(sb.String()), &got); err != nil {
		t.Fatalf("%v\n%s", err, sb.String())
	}
	var want []string
	for _, n := range names {
		if n != "" {
			want = append(want, n)
		}
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got.AllowTools, want) {
		t.Errorf("round trip\n got %q\nwant %q", got.AllowTools, want)
	}
}

func TestUnsafeNamesNotSuggested(t *testing.T) {
	bad := []string{"a\nb", "a\rb", "a\tb", "a\x00b", "a\x7fb", "a\u0085b", "a b"}
	var lines []string
	for _, n := range bad {
		b, _ := json.Marshal(n)
		lines = append(lines, `{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":`+string(b)+`,"allowed":true}`)
	}
	lines = append(lines, `{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"fine","allowed":true}`)
	r := analyzeLines(t, lines...)
	if got := r.Allow()["s"]; !reflect.DeepEqual(got, []string{"fine"}) {
		t.Errorf("Allow = %q", got)
	}
	if len(r.Unsafe()["s"]) != len(bad) {
		t.Errorf("Unsafe = %q", r.Unsafe()["s"])
	}
}

func TestAllowNeedsASuccess(t *testing.T) {
	r := analyzeLines(t,
		`{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"bad","allowed":true,"status_code":500}`,
		`{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"mixed","allowed":true,"status_code":500}`,
		`{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"mixed","allowed":true}`,
	)
	if got := r.Allow()["s"]; !reflect.DeepEqual(got, []string{"mixed"}) {
		t.Errorf("Allow = %q", got)
	}
	if got := r.FailedOnly()["s"]; !reflect.DeepEqual(got, []string{"bad"}) {
		t.Errorf("FailedOnly = %q", got)
	}
}

func TestTruncatedToolNameSkipped(t *testing.T) {
	trunc := strings.Repeat("a", audit.MaxToolBytes-3) + "..."
	r := analyzeLines(t,
		`{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"`+trunc+`","allowed":true}`,
		`{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"dots...","allowed":true}`,
	)
	if r.InWindow != 1 || r.Skipped != 1 || !reflect.DeepEqual(r.Truncated()["s"], []string{trunc}) {
		t.Errorf("InWindow=%d Skipped=%d Truncated=%v", r.InWindow, r.Skipped, r.Truncated())
	}
	if got := r.Allow()["s"]; !reflect.DeepEqual(got, []string{"dots..."}) {
		t.Errorf("Allow = %q", got)
	}
}

func TestSafeNameRejectsOddCharacters(t *testing.T) {
	for _, n := range []string{"a\ufffeb", "a\uffffb", "a\U0001fffeb", "a\ufdd0b", "bad\ufffdx", "a\u202eb", "a\u200eb", "a\u2066b", "a\u200bb", "a\ufeffb"} {
		if SafeName(n) {
			t.Errorf("SafeName(%q) = true", n)
		}
	}
	r := analyzeLines(t, `{"time":"2026-12-17T00:00:00Z","server":"s","method":"tools/call","tool":"bad\ud800x","allowed":true}`)
	if len(r.Allow()) != 0 || len(r.Unsafe()["s"]) != 1 {
		t.Errorf("lone surrogate: allow=%v unsafe=%v", r.Allow(), r.Unsafe())
	}
}
