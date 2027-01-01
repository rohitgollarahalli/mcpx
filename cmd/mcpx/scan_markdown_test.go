package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/scan"
)

func TestWriteScanReportMarkdownOutStillWrittenOnStdoutError(t *testing.T) {
	rep := &scan.Report{
		Configs: []scan.ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 1}},
		Servers: []scan.ServerResult{{Server: scan.Server{Name: "ok"}, Tools: []string{"ping"}}},
	}
	mdPath := filepath.Join(t.TempDir(), "mcpx.md")
	var stderr bytes.Buffer
	code := writeScanReport(rep, failingWriter{}, &stderr, scanOutput{
		format:        "json",
		markdownOut:   mdPath,
		failThreshold: scan.SevHigh,
	})
	if code != scanExitError {
		t.Fatalf("exit = %d, want %d", code, scanExitError)
	}
	got, err := os.ReadFile(mdPath) //nolint:gosec // temp file in test
	if err != nil {
		t.Fatalf("read markdown-out: %v", err)
	}
	if !strings.HasPrefix(string(got), "## mcpx scan\n") {
		t.Errorf("markdown-out missing heading:\n%s", got)
	}
}

func TestWriteScanReportMarkdownFormat(t *testing.T) {
	rep := &scan.Report{
		Configs: []scan.ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 1}},
		Servers: []scan.ServerResult{{Server: scan.Server{Name: "ok"}, Tools: []string{"ping"}}},
	}
	var stdout, stderr bytes.Buffer
	code := writeScanReport(rep, &stdout, &stderr, scanOutput{
		format:        "markdown",
		failThreshold: scan.SevHigh,
	})
	if code != scanExitOK {
		t.Fatalf("exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "## mcpx scan\n") {
		t.Errorf("stdout does not start with markdown heading:\n%s", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr: %s", stderr.String())
	}
}

func TestWriteScanReportMarkdownOutWritesOnExit1And2(t *testing.T) {
	tests := []struct {
		name     string
		rep      *scan.Report
		wantCode int
		wantSub  string
	}{
		{
			name: "findings exit 1",
			rep: &scan.Report{
				Configs:  []scan.ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 1}},
				Servers:  []scan.ServerResult{{Server: scan.Server{Name: "evil"}, Tools: []string{"t"}}},
				Findings: []scan.Finding{{RuleID: "MCPX002", Rule: "prompt-injection", Severity: scan.SevHigh, Server: "evil", Tool: "t", Location: "description", Message: "bad"}},
			},
			wantCode: scanExitFindings,
			wantSub:  "| high |",
		},
		{
			name: "partial exit 2",
			rep: &scan.Report{
				Configs: []scan.ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 2}},
				Servers: []scan.ServerResult{
					{Server: scan.Server{Name: "ok"}, Tools: []string{"ping"}},
					{Server: scan.Server{Name: "broken"}, Error: "dial failed"},
				},
			},
			wantCode: scanExitError,
			wantSub:  "**Partial scan:**",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mdPath := filepath.Join(t.TempDir(), "mcpx.md")
			var stdout, stderr bytes.Buffer
			code := writeScanReport(tc.rep, &stdout, &stderr, scanOutput{
				format:        "json",
				markdownOut:   mdPath,
				failThreshold: scan.SevHigh,
			})
			if code != tc.wantCode {
				t.Fatalf("exit = %d, want %d (stderr=%s)", code, tc.wantCode, stderr.String())
			}
			if !strings.HasPrefix(strings.TrimSpace(stdout.String()), "{") {
				t.Errorf("expected JSON on stdout:\n%s", stdout.String())
			}
			got, err := os.ReadFile(mdPath) //nolint:gosec // temp file in test
			if err != nil {
				t.Fatalf("read markdown-out: %v", err)
			}
			if !strings.Contains(string(got), tc.wantSub) {
				t.Errorf("markdown-out missing %q:\n%s", tc.wantSub, got)
			}
		})
	}
}

func TestWriteScanReportMarkdownOutUnwritableWarnsAndKeepsExitCode(t *testing.T) {
	rep := &scan.Report{
		Configs: []scan.ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 1}},
		Servers: []scan.ServerResult{{Server: scan.Server{Name: "ok"}, Tools: []string{"ping"}}},
	}
	unwritable := filepath.Join(t.TempDir(), "no-such-dir", "mcpx.md")
	var stdout, stderr bytes.Buffer
	code := writeScanReport(rep, &stdout, &stderr, scanOutput{
		format:        "json",
		markdownOut:   unwritable,
		failThreshold: scan.SevHigh,
	})
	if code != scanExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if !strings.Contains(stderr.String(), "--markdown-out") {
		t.Errorf("expected warning on stderr, got: %q", stderr.String())
	}
}

func TestWriteMarkdownFileBehavior(t *testing.T) {
	rep := &scan.Report{
		Configs: []scan.ConfigFile{{Path: ".mcp.json", Client: "config", Servers: 1}},
		Servers: []scan.ServerResult{{Server: scan.Server{Name: "ok"}, Tools: []string{"ping"}}},
	}

	t.Run("preserves 0600 on overwrite", func(t *testing.T) {
		mdPath := filepath.Join(t.TempDir(), "scan.md")
		if err := os.WriteFile(mdPath, []byte("old"), 0o600); err != nil { //nolint:gosec // test fixture
			t.Fatal(err)
		}
		if err := writeMarkdownFile(rep, mdPath, scan.MarkdownOptions{}); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			return
		}
		fi, err := os.Stat(mdPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Errorf("mode = %o, want 600", got)
		}
	})

	t.Run("follows symlink", func(t *testing.T) {
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.md")
		linkPath := filepath.Join(dir, "link.md")
		if err := os.WriteFile(realPath, []byte("old"), 0o600); err != nil { //nolint:gosec // test fixture
			t.Fatal(err)
		}
		if err := os.Symlink(realPath, linkPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks unavailable: %v", err)
			}
			t.Fatal(err)
		}
		if err := writeMarkdownFile(rep, linkPath, scan.MarkdownOptions{}); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(linkPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s was replaced instead of following symlink", linkPath)
		}
		got, err := os.ReadFile(realPath) //nolint:gosec // test fixture
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(got), "## mcpx scan\n") {
			t.Errorf("symlink target not updated: %q", got)
		}
	})

	t.Run("leaves existing file unchanged on render error", func(t *testing.T) {
		mdPath := filepath.Join(t.TempDir(), "scan.md")
		if err := os.WriteFile(mdPath, []byte("original"), 0o600); err != nil { //nolint:gosec // test fixture
			t.Fatal(err)
		}
		wantErr := errors.New("render failed")
		err := writeMarkdownWith(mdPath, func(io.Writer) error { return wantErr })
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
		got, err := os.ReadFile(mdPath) //nolint:gosec // test fixture
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "original" {
			t.Errorf("file changed on render error: got %q, want %q", got, "original")
		}
	})
}

func TestRunScanMarkdownFlags(t *testing.T) {
	_, managedSettingsPath := isolateScanEnvironment(t)
	mdPath := filepath.Join(t.TempDir(), "mcpx.md")
	var stdout, stderr bytes.Buffer
	code := runScanWithManagedSettingsPath(
		[]string{"--demo", "--format", "markdown", "--markdown-out", mdPath, "--min-severity", "critical"},
		&stdout,
		&stderr,
		managedSettingsPath,
	)
	if code != scanExitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%s)", code, scanExitFindings, stderr.String())
	}
	got, err := os.ReadFile(mdPath) //nolint:gosec // temp file in test
	if err != nil {
		t.Fatalf("read markdown-out: %v", err)
	}
	if !bytes.Equal(stdout.Bytes(), got) {
		t.Errorf("--markdown-out differs from stdout:\nstdout:\n%s\nfile:\n%s", stdout.String(), got)
	}
	if !strings.Contains(string(got), "below `--min-severity critical` hidden.") {
		t.Errorf("expected --min-severity critical note in output:\n%s", got)
	}
}
