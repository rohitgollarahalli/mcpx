package suggest

import (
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
