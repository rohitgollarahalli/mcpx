package stdio

import (
	"context"
	"sync"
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

// stopMidWrite cancels a call while its write to c's deaf server is stuck and
// returns once the write has returned and marked the server dead.
func stopMidWrite(t *testing.T, c *Client) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := c.Call(ctx, bigCall()); done <- err }()
	waitPending(t, c)
	cancel()
	errWithin(t, "stopped call", done, 10*time.Second)
	lctx, lcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer lcancel()
	if err := c.lockWrite(lctx); err != nil {
		t.Fatalf("write did not finish: %v", err)
	}
	c.unlockWrite()
	if _, running := genRunning(c); running {
		t.Fatal("server still marked running after a stopped write")
	}
}

// Close must wait for a child that a stopped write killed, even though the
// write has already marked the server as not running (#237).
func TestCloseWaitsForChildStoppedByWrite(t *testing.T) {
	c := deafClient(t, time.Minute)
	c.mu.Lock()
	pid, exited := c.cmd.Process.Pid, c.exited
	c.mu.Unlock()
	t.Cleanup(func() { killPid(pid) })

	stopMidWrite(t, c)
	closeWithin(t, c, 15*time.Second)
	select {
	case <-exited:
	default:
		t.Errorf("Close returned before child %d, stopped by the write, had exited", pid)
	}
	assertGoneNow(t, pid)
}

// After a stopped write, a call made once the respawn backoff is over waits
// for the stopped child to be reaped before it starts a second one (#237).
func TestRespawnWaitsForStoppedChildToExit(t *testing.T) {
	c := deafClient(t, time.Minute)
	c.mu.Lock()
	exited := c.exited
	c.mu.Unlock()
	gen0, _ := genRunning(c)

	entered, release := make(chan struct{}), make(chan struct{})
	var once, held sync.Once
	// Only the first exit (the stopped child's) is held.
	hook := func() { held.Do(func() { close(entered); <-release }) }
	c.testHookBeforeExit.Store(&hook)
	t.Cleanup(func() { once.Do(func() { close(release) }) })

	stopMidWrite(t, c)
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the stopped child was never reaped")
	}
	// The old child's exit is held open. Skip the backoff and make a call.
	c.mu.Lock()
	c.lastSpawn = time.Time{}
	c.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer ccancel()
		_, err := c.Call(cctx, []byte(`{"jsonrpc":"2.0","id":3,"method":"echo","params":"x"}`))
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	if gen, _ := genRunning(c); gen != gen0 {
		t.Fatalf("a second child (gen %d) was started before the first had exited", gen)
	}
	select {
	case err := <-done:
		t.Fatalf("the call returned (%v) while the stopped child's exit was still pending", err)
	default:
	}

	once.Do(func() { close(release) })
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("call after the stopped child exited: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the call never returned after the stopped child exited")
	}
	select {
	case <-exited:
	default:
		t.Error("a new child started before the old one's exit was closed")
	}
	if gen, running := genRunning(c); gen != gen0+1 || !running {
		t.Errorf("gen %d running %v after the respawn, want gen %d running", gen, running, gen0+1)
	}
}
