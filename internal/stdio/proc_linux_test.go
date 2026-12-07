//go:build linux

package stdio

import (
	"fmt"
	"os/exec"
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

// killGroup must signal while the child is unreaped and never after: once the
// leader is reaped its pid may be reused by an unrelated process group.
func TestKillGroupNeverAfterReap(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	setProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep binary: %v", err)
	}
	r := newReaper(cmd)
	done := make(chan error, 1)
	go func() { done <- r.wait(nil) }()
	if !r.killGroup() {
		t.Fatal("killGroup did not signal an unreaped child")
	}
	<-done
	if r.killGroup() {
		t.Error("killGroup signalled after the child was reaped")
	}
}

// With killOnExit set, the group is killed in the window where the leader has
// exited but is not yet reaped.
func TestWaitKillsGroupMembersWhenAsked(t *testing.T) {
	cmd := exec.Command("sh", "-c", "sleep 30 & echo $!; exit 0")
	setProcessGroup(cmd)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Skipf("no sh: %v", err)
	}
	var pid int
	fmt.Fscan(out, &pid)
	t.Cleanup(func() { killPid(pid) })
	if err := newReaper(cmd).wait(func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	assertGone(t, pid)
}
