package stdio

import (
	"context"
	"testing"
	"time"
)

// A write stopped by its caller's context must have killed the child by the
// time it returns, even if the stop's own kill has not run yet. Otherwise the
// server is marked dead while the child lives, and a queued call can spawn a
// second child, or Close can return, with the first still running (#237).
func TestStoppedWriteKillsChildBeforeReturning(t *testing.T) {
	c := deafClient(t, time.Minute)
	c.mu.Lock()
	pid := c.cmd.Process.Pid
	stdin := c.stdin
	c.mu.Unlock()
	t.Cleanup(func() { killPid(pid) })

	release, entered := make(chan struct{}), make(chan struct{})
	testHookBeforeStopKill = func() { close(entered); <-release }
	t.Cleanup(func() { <-entered; testHookBeforeStopKill = nil })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := c.Call(ctx, bigCall()); done <- err }()
	waitPending(t, c)
	cancel()
	<-entered
	// The stop has claimed the outcome and is held before its kill. Closing
	// stdin (as Close does) ends the blocked write while the child still lives.
	_ = stdin.Close()
	errWithin(t, "stopped call", done, 10*time.Second)
	// Call may return on the cancel before the write has; the write lock is
	// free once the write has returned.
	lctx, lcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer lcancel()
	if err := c.lockWrite(lctx); err != nil {
		t.Fatalf("write did not finish: %v", err)
	}
	c.unlockWrite()
	if _, running := genRunning(c); running {
		t.Error("server still marked running after a stopped write")
	}
	assertGone(t, pid) // SIGKILL lands asynchronously; the hold keeps the child alive for good without the fix
	close(release)
}
