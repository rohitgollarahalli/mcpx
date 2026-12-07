//go:build unix

package stdio

import (
	"syscall"
	"testing"
	"time"
)

func killPid(pid int) { _ = syscall.Kill(pid, syscall.SIGKILL) }

// assertGone fails unless the process is gone (or only a zombie awaiting
// its reaper) shortly after Close returned.
func assertGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("grandchild %d survived Close; the process group should have been killed", pid)
}
