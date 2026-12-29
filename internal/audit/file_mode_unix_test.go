//go:build !windows

package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// withUmask sets the process umask for the test and restores it after. The
// umask is process-wide, so these tests must not run in parallel.
func withUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

func TestNewFileOutputCreatesFileWithMode0600(t *testing.T) {
	// umask 0 so the mode is exactly what the code asked for.
	withUmask(t, 0)
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := New(config.AuditConfig{Enabled: true, Output: "file", Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Log(Entry{Server: "s", Method: "tools/call", Allowed: true})
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("new audit file mode = %o, want 600", got)
	}
}

func TestNewFileOutputKeepsExistingFileMode(t *testing.T) {
	withUmask(t, 0)
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := New(config.AuditConfig{Enabled: true, Output: "file", Path: path})
	if err != nil {
		t.Fatal(err)
	}
	l.Log(Entry{Server: "s", Method: "tools/call", Allowed: true})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o644 {
		t.Errorf("existing audit file mode = %o, want 644 (unchanged)", got)
	}
	b, _ := os.ReadFile(path)
	if len(b) <= len("old\n") || string(b[:4]) != "old\n" {
		t.Errorf("existing content not preserved/appended: %q", b)
	}
}
