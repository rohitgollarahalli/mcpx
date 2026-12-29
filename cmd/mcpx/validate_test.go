package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateFlagValidConfig(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: 127.0.0.1:0\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n  - name: b\n    url: http://127.0.0.1:2/mcp\n")

	cmd := exec.Command(exe, "-validate", "-c", path) //nolint:gosec
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("validate failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != "config ok: 2 server(s)" {
		t.Errorf("stdout %q, want %q", got, "config ok: 2 server(s)")
	}
	if stderr.String() != "" {
		t.Errorf("stderr %q, want empty", stderr.String())
	}
}

func TestValidateFlagNoUnenforcedWarning(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: 127.0.0.1:0\nservers:\n  - name: a\n    url: http://127.0.0.1:9/mcp\ninspection:\n  tool_integrity: enforce\nlimits:\n  max_tools_per_server: 5\n")

	cmd := exec.Command(exe, "-validate", "-c", path) //nolint:gosec
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("validate failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != "config ok: 1 server(s)" {
		t.Errorf("stdout %q, want %q", got, "config ok: 1 server(s)")
	}
	if strings.Contains(stderr.String(), "not enforced") {
		t.Errorf("stderr %q contains unenforced warning", stderr.String())
	}
	if strings.Contains(stderr.String(), "WARN") {
		t.Errorf("stderr %q contains a WARN line", stderr.String())
	}
}

func TestValidateFlagInvalidConfig(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: 127.0.0.1:0\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\nfoo_bar: 1\n")

	cmd := exec.Command(exe, "-validate", "-c", path) //nolint:gosec
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		t.Fatalf("expected failure, got success\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Errorf("exit code = %v, want 1", err)
	}
	if stdout.String() != "" {
		t.Errorf("stdout %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "foo_bar") {
		t.Errorf("stderr %q missing error about foo_bar", stderr.String())
	}
}

func TestValidateFlagAuditLogCannotBeOpened(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: 127.0.0.1:0\n"+auditFileYAML("/proc/nope/audit.log")+"servers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n")

	cmd := exec.Command(exe, "-validate", "-c", path) //nolint:gosec
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		t.Fatalf("expected failure, got success\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Errorf("exit code = %v, want 1", err)
	}
	if stdout.String() != "" {
		t.Errorf("stdout %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "audit") {
		t.Errorf("stderr %q missing error about audit log", stderr.String())
	}
}

func TestValidateFlagBadListenAddress(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: not-an-address\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n")

	cmd := exec.Command(exe, "-validate", "-c", path) //nolint:gosec
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		t.Fatalf("expected failure, got success\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Errorf("exit code = %v, want 1", err)
	}
	if stdout.String() != "" {
		t.Errorf("stdout %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "listen:") {
		t.Errorf("stderr %q missing listen prefix", stderr.String())
	}
	if !strings.Contains(stderr.String(), "missing port in address") {
		t.Errorf("stderr %q missing error about missing port", stderr.String())
	}
}

func TestValidateFlagBadListenLeavesNoAuditFile(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.log")
	path := filepath.Join(dir, "mcpx.yaml")
	writeConfig(t, path, "listen: nope\n"+auditFileYAML(auditPath)+"servers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n")

	cmd := exec.Command(exe, "-validate", "-c", path) //nolint:gosec
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		t.Fatalf("expected failure, got success\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Errorf("exit code = %v, want 1", err)
	}
	if stdout.String() != "" {
		t.Errorf("stdout %q, want empty", stdout.String())
	}
	if !strings.HasPrefix(stderr.String(), "listen:") {
		t.Errorf("stderr %q does not start with listen:", stderr.String())
	}
	if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
		t.Errorf("audit file exists or stat failed: %v", err)
	}
}

func TestValidateFlagBadServerURL(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: 127.0.0.1:0\nservers:\n  - name: a\n    url: \"://nohost\"\n")

	cmd := exec.Command(exe, "-validate", "-c", path) //nolint:gosec
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		t.Fatalf("expected failure, got success\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Errorf("exit code = %v, want 1", err)
	}
	if stdout.String() != "" {
		t.Errorf("stdout %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "parsing URL") {
		t.Errorf("stderr %q missing URL parse error", stderr.String())
	}
}

func TestValidateFlagListenPort(t *testing.T) {
	cases := []struct {
		name   string
		listen string
		ok     bool
	}{
		{name: "port zero", listen: ":0", ok: true},
		{name: "empty port", listen: "127.0.0.1:", ok: true},
		{name: "named port", listen: "localhost:http", ok: true},
		{name: "ipv6 port zero", listen: "[::1]:0", ok: true},
		{name: "port too high", listen: "127.0.0.1:99999", ok: false},
		{name: "negative port", listen: "127.0.0.1:-1", ok: false},
		{name: "non-numeric port", listen: "127.0.0.1:abc", ok: false},
		{name: "unix socket", listen: "unix:/tmp/x.sock", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "mcpx.yaml")
			writeConfig(t, path, fmt.Sprintf("listen: %q\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n", tc.listen))

			cmd := exec.Command(exe, "-validate", "-c", path) //nolint:gosec
			cmd.Env = append(os.Environ(), runMainEnv+"=1")
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err = cmd.Run()
			if tc.ok {
				if err != nil {
					t.Fatalf("validate failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
				}
				if got := strings.TrimSpace(stdout.String()); got != "config ok: 1 server(s)" {
					t.Errorf("stdout %q, want %q", got, "config ok: 1 server(s)")
				}
				return
			}
			if err == nil {
				t.Fatalf("expected failure, got success\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
			}
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 1 {
				t.Errorf("exit code = %v, want 1", err)
			}
			if stdout.String() != "" {
				t.Errorf("stdout %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), "listen:") {
				t.Errorf("stderr %q missing listen error", stderr.String())
			}
		})
	}
}
