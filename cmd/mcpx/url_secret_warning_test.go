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

const keyedServer = "listen: 127.0.0.1:0\nservers:\n  - name: keyed\n    url: http://127.0.0.1:1/mcp?api_key=SECRET-IN-URL\n"

func checkURLSecretLog(t *testing.T, logs string) {
	t.Helper()
	var warn string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "do not put keys in URLs") {
			warn = line
		}
	}
	if warn == "" || !strings.Contains(warn, "WARN") || !strings.Contains(warn, "keyed") {
		t.Fatalf("no WARN naming the server in the log:\n%s", logs)
	}
	if strings.Contains(logs, "SECRET-IN-URL") {
		t.Errorf("log leaks the URL secret:\n%s", logs)
	}
}

// Reload logs the warning, and it does not repeat a secret.
func TestReloadWarnsOnSecretInURL(t *testing.T) {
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
	writeConfig(t, path, keyedServer)
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload was rejected: %v", err)
	}
	checkURLSecretLog(t, buf.String())
}

// Startup: the real main(), run in a child process, logs the warning.
func TestStartupWarnsOnSecretInURL(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, keyedServer)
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
	checkURLSecretLog(t, logs)
}
