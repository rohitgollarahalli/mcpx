package main

import (
	"bufio"
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

const (
	corsIgnoredText   = "cors block sets allowed_origins but cors.enabled is not true"
	corsIgnoredOrigin = "https://app.example.com"
	corsIgnoredBlock  = "cors:\n  enabled: false\n  allowed_origins:\n    - " + corsIgnoredOrigin + "\n"
)

func checkCORSIgnoredLog(t *testing.T, logs string) {
	t.Helper()
	var warn string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, corsIgnoredText) {
			warn = line
		}
	}
	if warn == "" {
		t.Fatalf("no cors-ignored warning in the log:\n%s", logs)
	}
	if !strings.Contains(warn, "WARN") {
		t.Errorf("cors-ignored line is not a WARN: %s", warn)
	}
	if strings.Contains(logs, corsIgnoredOrigin) {
		t.Errorf("log leaks the configured origin:\n%s", logs)
	}
}

func TestStartupWarnsOnIgnoredCORSBlock(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: 127.0.0.1:0\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n"+corsIgnoredBlock)

	cmd := exec.Command(exe, "-c", path) //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() {
		var logs strings.Builder
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			logs.WriteString(sc.Text() + "\n")
			if strings.Contains(sc.Text(), "mcpx gateway starting") {
				break
			}
		}
		done <- logs.String()
	}()
	var logs string
	select {
	case logs = <-done:
	case <-time.After(30 * time.Second):
		t.Error("gateway did not log its startup line within 30s")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if t.Failed() {
		return
	}
	if !strings.Contains(logs, "mcpx gateway starting") {
		t.Fatalf("gateway did not start:\n%s", logs)
	}
	checkCORSIgnoredLog(t, logs)
}

func TestReloadWarnsOnIgnoredCORSBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, authTestBase)
	initial, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rl := newTestReloader(t, initial)

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	if err := rl.apply(initial); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), corsIgnoredText) {
		t.Fatalf("warning without a cors block:\n%s", buf.String())
	}

	writeConfig(t, path, authTestBase+corsIgnoredBlock)
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload was rejected: %v", err)
	}
	checkCORSIgnoredLog(t, buf.String())
}
