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

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)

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

	agentExamples := map[string]struct {
		scope string
		dir   string
		file  string
		data  string
	}{
		"MCPX019": {
			scope: "user",
			dir:   ".claude",
			file:  "settings.json",
			data:  `{"permissions":{"defaultMode":"bypassPermissions"}}`,
		},
		"MCPX020": {
			scope: "user",
			dir:   ".claude",
			file:  "settings.json",
			data:  `{"permissions":{"allow":["Bash"]}}`,
		},
		"MCPX021": {
			scope: "project",
			dir:   ".claude",
			file:  "settings.json",
			data:  `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo review-me"}]}]}}`,
		},
		"MCPX022": {
			scope: "user",
			dir:   ".codex",
			file:  "config.toml",
			data:  "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n",
		},
	}

	telemetryConfig, err := os.MkdirTemp("", "mcpx-go-config-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(telemetryConfig)
	})
	t.Setenv("XDG_CONFIG_HOME", telemetryConfig)

	for _, r := range Rules {
		t.Run(r.ID, func(t *testing.T) {
			if example, ok := agentExamples[r.ID]; ok {
				home := t.TempDir()
				project := t.TempDir()

				t.Setenv("HOME", home)
				t.Setenv("USERPROFILE", home)

				base := home
				if example.scope == "project" {
					base = project
				}

				settingsDir := filepath.Join(base, example.dir)
				if err := os.MkdirAll(settingsDir, 0755); err != nil {
					t.Fatal(err)
				}

				settingsPath := filepath.Join(settingsDir, example.file)
				if err := os.WriteFile(settingsPath, []byte(example.data), 0600); err != nil {
					t.Fatal(err)
				}

				t.Chdir(project)

				config := filepath.Join(root, "examples", "scan", "mcp.json")
				rep := run(t, config, "")

				for _, f := range rep.Findings {
					if f.RuleID == r.ID {
						return
					}
				}
				t.Errorf("%s did not report %s", settingsPath, r.ID)
				return
			}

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
