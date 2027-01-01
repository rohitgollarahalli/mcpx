//go:build unix

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A named pipe as the config path must not block the poll (opening a FIFO
// waits for a writer) and must not be read (the bytes belong to a SIGHUP
// reload). It is compared by mtime and size like any non-regular file.
func TestWatch_FIFOConfigIsNotOpenedOrRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	// Hold a writer open without blocking (a non-blocking write open of
	// a FIFO needs a reader, so open our own reader non-blocking first)
	// and put bytes in the pipe. If the watcher reads them, the pipe
	// drains.
	rd, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	wr, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer wr.Close()
	payload := []byte("listen: \":1\"\n")
	if _, err := wr.Write(payload); err != nil {
		t.Fatal(err)
	}

	done := make(chan *testPoller, 1)
	go func() {
		p := newTestPoller(t, path, nil)
		p.step(4)
		done <- p
	}()
	select {
	case p := <-done:
		p.want(0, 0, "FIFO config")
	case <-time.After(2 * time.Second):
		// Unblock the stuck goroutine so the test can end: it is parked
		// in open(2) on the FIFO.
		t.Fatal("polling a FIFO config blocked for more than 2s")
	}
	// Nothing was read: all the bytes are still in the pipe.
	buf := make([]byte, 64)
	n, err := rd.Read(buf)
	if err != nil || n != len(payload) {
		t.Fatalf("read %d bytes (err %v) from the pipe, want the %d the watcher must not have consumed", n, err, len(payload))
	}
}

// A FIFO that has no writer at all must not block either.
func TestWatch_FIFOWithoutWriterDoesNotBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan struct{})
	go func() {
		p := newTestPoller(t, path, nil)
		p.step(3)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		// Release the goroutine parked in open(2).
		if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		t.Fatal("polling a FIFO with no writer blocked for more than 2s")
	}
}

// A symlink to a regular file is followed and hashed, so a same-size,
// same-mtime rotation behind the link is still seen.
func TestWatch_SymlinkToRegularFileIsHashed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yaml")
	link := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, target, fmt.Sprintf(tokenYAMLFmt, "old-token-0000000000"))
	mtime := mtimeOf(t, target)
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	p := newTestPoller(t, link, nil)
	writeKeepMtime(t, target, fmt.Sprintf(tokenYAMLFmt, "new-token-1111111111"), mtime)
	p.step(3)
	p.want(1, 0, "same-size same-mtime edit behind a symlink")
}

// If the config path is swapped for a writer-less FIFO between os.Stat and
// open(2), hashSnapshot must not block waiting for a writer: opening with
// O_NONBLOCK lets f.Stat reject the FIFO immediately with errNotRegular.
func TestWatch_HashSnapshotFIFODoesNotBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := hashSnapshot(path)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err != errNotRegular {
			t.Fatalf("hashSnapshot(FIFO) err = %v, want %v", err, errNotRegular)
		}
	case <-time.After(2 * time.Second):
		// Unblock the goroutine parked in open(2) on the FIFO.
		if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
		t.Fatal("hashSnapshot on a writer-less FIFO blocked for more than 2s")
	}
}

// Swapping a watched regular config file for a writer-less FIFO must return
// within the timeout and leave the current valid config in place.
func TestWatch_FIFOSwapKeepsCurrentConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, fmt.Sprintf(tokenYAMLFmt, "initial-token-00000"))
	p := newTestPoller(t, path, nil)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan struct{})
	go func() {
		p.step(3)
		close(done)
	}()
	select {
	case <-done:
		p.want(0, 0, "config swapped for writer-less FIFO")
	case <-time.After(2 * time.Second):
		if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
		t.Fatal("polling after swapping config to a writer-less FIFO blocked for more than 2s")
	}
}
