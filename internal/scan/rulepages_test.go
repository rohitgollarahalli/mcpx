package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEveryRuleHasAPage(t *testing.T) {
	dir := filepath.Join("..", "..", "docs", "rules")
	want := map[string]bool{}
	for _, r := range Rules {
		file := r.ID + ".md"
		want[file] = true
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Errorf("%s has no page: %v", r.ID, err)
			continue
		}
		page := strings.ReplaceAll(string(data), "\r\n", "\n")
		if !strings.HasPrefix(page, "# "+r.ID+" "+r.Name+"\n") {
			t.Errorf("%s: the first line must be %q", file, "# "+r.ID+" "+r.Name)
		}
		for _, h := range []string{"What it flags", "Why it matters", "Example", "False positives", "How to fix or suppress"} {
			if !strings.Contains(page, "\n## "+h+"\n") {
				t.Errorf("%s has no %q heading", file, h)
			}
		}
	}
	pages, err := filepath.Glob(filepath.Join(dir, "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pages {
		if !want[filepath.Base(p)] {
			t.Errorf("%s does not match any rule", p)
		}
	}
}

// TestRulePageExamples runs the sample config behind each rule page and
// checks that the rule fires. A rule without its own file in examples/rules
// uses the demo config.
func TestRulePageExamples(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the sample servers with go run")
	}
	t.Chdir(filepath.Join("..", ".."))

	run := func(t *testing.T, config, baseline string) *Report {
		t.Helper()
		rep, err := Run(context.Background(), Options{
			Paths:    []string{config},
			Baseline: baseline,
			Timeout:  3 * time.Minute, // go run may have to compile first
		})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	for _, r := range Rules {
		t.Run(r.ID, func(t *testing.T) {
			config := filepath.Join("examples", "rules", r.ID+".json")
			baseline := ""
			if r.ID == "MCPX006" {
				// Record the first version of the tools, then scan the changed one.
				baseline = filepath.Join(t.TempDir(), "baseline.json")
				run(t, filepath.Join("examples", "rules", r.ID+"-before.json"), baseline)
				config = filepath.Join("examples", "rules", r.ID+"-after.json")
			} else if _, err := os.Stat(config); err != nil {
				config = filepath.Join("examples", "scan", "mcp.json")
			}

			rep := run(t, config, baseline)
			for _, f := range rep.Findings {
				if f.RuleID == r.ID {
					return
				}
			}
			for _, s := range rep.Servers {
				if s.Error != "" {
					t.Logf("server %s: %s", s.Name, s.Error)
				}
			}
			t.Errorf("%s did not report %s", config, r.ID)
		})
	}
}