package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

const minimalYAML = `
listen: ":8080"
servers:
  - name: filesystem
    url: http://localhost:3001
`

const updatedYAML = `
listen: ":9090"
servers:
  - name: filesystem
    url: http://localhost:3001
  - name: database
    url: http://localhost:3002
`

const invalidYAML = `
listen: ""
servers:
  - name: filesystem
    url: http://localhost:3001
`

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestWatch_ReloadsOnChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	var reloads atomic.Int32
	gotCfg := make(chan *Config, 4)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go Watch(ctx, path, 20*time.Millisecond, func(c *Config) error {
		reloads.Add(1)
		gotCfg <- c
		return nil
	}, func(err error) {
		t.Errorf("unexpected watcher error: %v", err)
	})

	// Wait a tick — the initial state should NOT trigger a reload.
	time.Sleep(80 * time.Millisecond)
	if got := reloads.Load(); got != 0 {
		t.Fatalf("expected no reload before file change, got %d", got)
	}

	// Ensure the mtime actually advances on filesystems with coarse
	// timestamp resolution (some Windows FS have ~100ms granularity).
	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, updatedYAML)

	select {
	case c := <-gotCfg:
		if c.Listen != ":9090" {
			t.Errorf("expected listen :9090, got %q", c.Listen)
		}
		if len(c.Servers) != 2 {
			t.Errorf("expected 2 servers after reload, got %d", len(c.Servers))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not reload within 2s")
	}
}

func TestWatch_InvalidConfigReportedButKeepsWatching(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	var reloads atomic.Int32
	var errs atomic.Int32
	gotCfg := make(chan *Config, 4)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go Watch(ctx, path, 20*time.Millisecond, func(c *Config) error {
		reloads.Add(1)
		gotCfg <- c
		return nil
	}, func(err error) {
		errs.Add(1)
	})

	// First write an invalid config.
	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, invalidYAML)

	// Wait for the error to be reported.
	deadline := time.Now().Add(2 * time.Second)
	for errs.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if errs.Load() == 0 {
		t.Fatal("expected an error for invalid config")
	}
	if reloads.Load() != 0 {
		t.Fatalf("expected no successful reload for invalid config, got %d", reloads.Load())
	}

	// Recovery: write a valid updated config, watcher should reload.
	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, updatedYAML)

	select {
	case c := <-gotCfg:
		if c.Listen != ":9090" {
			t.Errorf("expected listen :9090 after recovery, got %q", c.Listen)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not recover after invalid config")
	}
}

func TestWatch_CancelStops(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Watch(ctx, path, 20*time.Millisecond, func(*Config) error { return nil }, nil)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Watch did not return after context cancel")
	}
}

// A config that fails to load because of something outside the file (a spec
// URL that is briefly down, here a missing spec file) is retried on later
// ticks without the file changing again, and the failure is reported once.
func TestWatch_RetriesFailedLoadUntilItSucceeds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	var errs atomic.Int32
	gotCfg := make(chan *Config, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Watch(ctx, path, 20*time.Millisecond, func(c *Config) error {
		gotCfg <- c
		return nil
	}, func(error) { errs.Add(1) })

	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, `{"servers": [{"name": "p", "transport": "openapi", "openapi": {"spec": "pets.json"}}]}`)
	time.Sleep(200 * time.Millisecond) // several failing ticks
	if n := errs.Load(); n != 1 {
		t.Fatalf("errors reported = %d, want exactly 1", n)
	}

	writeFile(t, filepath.Join(dir, "pets.json"), testSpec) // config file untouched
	select {
	case c := <-gotCfg:
		if len(c.Servers) != 1 || c.Servers[0].OpenAPI.Parsed == nil {
			t.Errorf("unexpected config after retry: %+v", c.Servers)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not retry the failed load")
	}
}

// A save that truncates the file before writing (os.WriteFile, many editors)
// can be observed as an empty file. An empty file parses as a valid config
// with no servers, so the watcher must never reload one.
func TestWatch_IgnoresEmptyFileMidWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	gotCfg := make(chan *Config, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Watch(ctx, path, 10*time.Millisecond, func(c *Config) error {
		gotCfg <- c
		return nil
	}, nil)

	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, "")
	select {
	case c := <-gotCfg:
		t.Fatalf("reloaded an empty file (listen %q, %d servers)", c.Listen, len(c.Servers))
	case <-time.After(200 * time.Millisecond):
	}

	writeFile(t, path, updatedYAML)
	select {
	case c := <-gotCfg:
		if c.Listen != ":9090" {
			t.Errorf("expected listen :9090, got %q", c.Listen)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not reload after the write completed")
	}
}

func TestWatch_FailedVersionBackoff(t *testing.T) {
	t.Run("explicit interval", func(t *testing.T) {
		checkFailedVersionBackoff(t, 2*time.Second)
	})
	t.Run("default interval", func(t *testing.T) {
		checkFailedVersionBackoff(t, 0)
	})
}

func checkFailedVersionBackoff(t *testing.T, pollInterval time.Duration) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	const interval = 2 * time.Second
	start := time.Unix(0, 0)
	now := start
	attempts, reports, reloads := 0, 0, 0
	loadErr := errors.New("spec unavailable")
	poll := configPoller(path, pollInterval, func() time.Time { return now }, func(string) (*Config, error) {
		attempts++
		now = now.Add(5 * time.Millisecond)
		return &Config{}, loadErr
	}, func(*Config) error {
		reloads++
		return nil
	}, func(error) { reports++ })

	writeFile(t, path, updatedYAML)
	now = start.Add(-interval)
	poll() // the first poll that sees a version waits for it to settle
	check := func(elapsed time.Duration, wantAttempts, wantReports int) {
		t.Helper()
		now = start.Add(elapsed)
		poll()
		if attempts != wantAttempts || reports != wantReports {
			t.Fatalf("at %v: attempts=%d reports=%d, want %d and %d", elapsed, attempts, reports, wantAttempts, wantReports)
		}
	}

	var elapsed time.Duration
	check(elapsed, 1, 1)
	delays := []int{2, 4, 8, 16, 32, 64, 128, 256, 300, 300}
	for i, seconds := range delays {
		elapsed += time.Duration(seconds) * time.Second
		if time.Duration(seconds)*time.Second > interval {
			check(elapsed-interval, i+1, 1)
		}
		check(elapsed, i+2, 1)
	}

	writeFile(t, path, invalidYAML)
	now = start.Add(elapsed)
	poll() // settle
	check(elapsed+interval, len(delays)+2, 2)
	loadErr = nil
	check(elapsed+2*interval, len(delays)+3, 2)
	check(elapsed+3*interval, len(delays)+3, 2)
	if reloads != 1 {
		t.Fatalf("reloads=%d, want 1", reloads)
	}
}

// A write that pauses part way can leave a prefix on disk that is valid
// YAML by itself, such as everything before the auth block (#193). The
// watcher must not load a version until it has stayed the same for about
// one interval of wall time.
func TestWatch_WaitsForFileToSettle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	now := time.Unix(0, 0)
	var got []*Config
	poll := configPoller(path, time.Second, func() time.Time { return now }, Load, func(c *Config) error {
		got = append(got, c)
		return nil
	}, func(err error) { t.Errorf("unexpected watcher error: %v", err) })

	// First half of a two-step write: valid on its own.
	writeFile(t, path, updatedYAML)
	poll()
	if len(got) != 0 {
		t.Fatalf("loaded a version on the first poll that saw it (listen %q)", got[0].Listen)
	}

	// The write finishes before the next poll: the half version is never applied.
	now = now.Add(time.Second)
	writeFile(t, path, updatedYAML+"auth:\n  enabled: true\n  type: bearer\n  token: s3cret-token-value\n")
	poll()
	if len(got) != 0 {
		t.Fatalf("loaded a version that was still changing (listen %q)", got[0].Listen)
	}

	// Unchanged for one interval: now it loads, once.
	now = now.Add(time.Second)
	poll()
	now = now.Add(time.Second)
	poll()
	if len(got) != 1 {
		t.Fatalf("reloads=%d after the file settled, want 1", len(got))
	}
	if got[0].Auth == nil || !got[0].Auth.Enabled {
		t.Fatalf("applied config has auth off, want the complete file")
	}
}

// After a slow poll the ticker can fire again at once, so two polls can run
// milliseconds apart. Seeing the same version twice that close together is
// not proof that the writer has finished.
func TestWatch_SettleIsTimeNotPollCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	now := time.Unix(0, 0)
	reloads := 0
	poll := configPoller(path, 2*time.Second, func() time.Time { return now }, Load, func(*Config) error {
		reloads++
		return nil
	}, func(err error) { t.Errorf("unexpected watcher error: %v", err) })

	writeFile(t, path, updatedYAML)
	poll()
	now = now.Add(5 * time.Millisecond) // back-to-back tick
	poll()
	if reloads != 0 {
		t.Fatalf("loaded a version seen for only 5ms")
	}
	now = now.Add(2 * time.Second)
	poll()
	if reloads != 1 {
		t.Fatalf("reloads=%d after the version stayed for an interval, want 1", reloads)
	}
}

// A config that loads but can't be applied is tried again with the same
// backoff as one that does not load, and is reported once (#205).
func TestWatch_RetriesConfigThatFailsToApply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	now := time.Unix(0, 0)
	applyErr := errors.New("building gateway")
	applies, reports, wantReports := 0, 0, 1
	poll := configPoller(path, time.Second, func() time.Time { return now }, Load, func(*Config) error {
		applies++
		return applyErr
	}, func(error) { reports++ })

	writeFile(t, path, updatedYAML)
	poll() // settle
	step := func(d time.Duration, wantApplies int) {
		t.Helper()
		now = now.Add(d)
		poll()
		if applies != wantApplies || reports != wantReports {
			t.Fatalf("at %v: applies=%d reports=%d, want %d and %d", now.Sub(time.Unix(0, 0)), applies, reports, wantApplies, wantReports)
		}
	}
	step(time.Second, 1)
	step(time.Second, 2) // first retry, after one interval
	step(time.Second, 2) // the second waits twice as long
	step(time.Second, 3) // and then runs
	applyErr = errors.New("another reason")
	wantReports = 2 // a new reason is reported, the old one was not again
	step(4*time.Second, 4)
	applyErr = nil         // whatever was missing is back
	step(8*time.Second, 5) // applied
	step(time.Hour, 5)     // and left alone from then on
}

const tokenYAMLFmt = `
listen: ":8080"
auth:
  enabled: true
  type: bearer
  token: %s
servers:
  - name: filesystem
    url: http://localhost:3001
`

// A rotated token of the same length, written inside the same mtime tick
// (coarse-timestamp filesystems, cached NFS attributes), must still be
// applied (#196).
func TestWatch_SeesSameSizeEditWithSameMtime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, fmt.Sprintf(tokenYAMLFmt, "old-token-0000000000"))
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mtime := fi.ModTime()

	now := time.Unix(0, 0)
	var got []*Config
	poll := configPoller(path, time.Second, func() time.Time { return now }, Load, func(c *Config) error {
		got = append(got, c)
		return nil
	}, func(err error) { t.Errorf("unexpected watcher error: %v", err) })

	writeFile(t, path, fmt.Sprintf(tokenYAMLFmt, "new-token-1111111111"))
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if fi2, _ := os.Stat(path); !fi2.ModTime().Equal(mtime) || fi2.Size() != fi.Size() {
		t.Fatalf("test setup: mtime/size not identical")
	}

	poll() // first sight of the new content
	if len(got) != 0 {
		t.Fatalf("applied on the first poll that saw it")
	}
	now = now.Add(time.Second)
	poll()
	if len(got) != 1 {
		t.Fatalf("reloads=%d after a same-size, same-mtime edit settled, want 1", len(got))
	}
	if tok := got[0].Auth.Token; tok != "new-token-1111111111" {
		t.Fatalf("applied token %q, want the rotated one", tok)
	}
	// Nothing further changes: no second reload.
	now = now.Add(5 * time.Second)
	poll()
	if len(got) != 1 {
		t.Fatalf("reloads=%d, want it to stay 1", len(got))
	}
}

// Same size and same mtime but changing content is still "changing":
// it is not applied until the content stays the same for an interval.
func TestWatch_SameSizeSameMtimeEditsStillSettle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, fmt.Sprintf(tokenYAMLFmt, "old-token-0000000000"))
	fi, _ := os.Stat(path)
	mtime := fi.ModTime()
	write := func(tok string) {
		writeFile(t, path, fmt.Sprintf(tokenYAMLFmt, tok))
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Unix(0, 0)
	var got []*Config
	poll := configPoller(path, time.Second, func() time.Time { return now }, Load, func(c *Config) error {
		got = append(got, c)
		return nil
	}, func(err error) { t.Errorf("unexpected watcher error: %v", err) })

	write("mid-token-aaaaaaaaaa")
	poll()
	now = now.Add(time.Second)
	write("new-token-1111111111") // changed again before it settled
	poll()
	if len(got) != 0 {
		t.Fatalf("applied a version that was still changing (%q)", got[0].Auth.Token)
	}
	now = now.Add(time.Second)
	poll()
	if len(got) != 1 || got[0].Auth.Token != "new-token-1111111111" {
		t.Fatalf("got %d reloads, want 1 with the final token", len(got))
	}
}

// A chmod in place leaves mtime and size alone, so the unreadable file
// looks unchanged: no reload and no error, as before #196.
func TestWatch_ChmodInPlaceStaysQuiet(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read any file")
	}
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)
	now := time.Unix(0, 0)
	poll := configPoller(path, time.Second, func() time.Time { return now }, Load, func(*Config) error {
		t.Errorf("reload of an unreadable file")
		return nil
	}, func(err error) { t.Errorf("unexpected watcher error: %v", err) })
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		poll()
		now = now.Add(time.Second)
	}
}

// A new version that mcpx can't read (renamed over the config with no
// read permission) must be reported through onError, once, and not
// applied. Hashing must not turn it into a silent no-op.
func TestWatch_UnreadableNewVersionIsReported(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read any file")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, fmt.Sprintf(tokenYAMLFmt, "old-token-0000000000"))
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(0, 0)
	var errs []error
	poll := configPoller(path, time.Second, func() time.Time { return now }, Load, func(*Config) error {
		t.Errorf("reload of an unreadable file")
		return nil
	}, func(err error) { errs = append(errs, err) })

	tmp := filepath.Join(dir, "mcpx.yaml.tmp")
	writeFile(t, tmp, fmt.Sprintf(tokenYAMLFmt, "new-token-1111111111"))
	later := fi.ModTime().Add(2 * time.Second)
	if err := os.Chtimes(tmp, later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmp, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 5; i++ {
		poll()
		now = now.Add(time.Second)
	}
	if len(errs) != 1 {
		t.Fatalf("onError called %d times (%v), want once", len(errs), errs)
	}
	if !errors.Is(errs[0], os.ErrPermission) {
		t.Fatalf("error %v, want a permission error", errs[0])
	}
}

// newTestPoller returns a configPoller driven by a fake clock, with
// collected reloads and errors. step polls once and advances the clock
// by one interval (1s).
type testPoller struct {
	t       *testing.T
	now     time.Time
	reloads []*Config
	errs    []error
	poll    func()
}

func newTestPoller(t *testing.T, path string, load func(string) (*Config, error)) *testPoller {
	t.Helper()
	p := &testPoller{t: t, now: time.Unix(1000, 0)}
	if load == nil {
		load = Load
	}
	p.poll = configPoller(path, time.Second, func() time.Time { return p.now }, load,
		func(c *Config) error { p.reloads = append(p.reloads, c); return nil },
		func(err error) { p.errs = append(p.errs, err) })
	return p
}

func (p *testPoller) step(n int) {
	for i := 0; i < n; i++ {
		p.poll()
		p.now = p.now.Add(time.Second)
	}
}

func (p *testPoller) want(reloads, errs int, what string) {
	p.t.Helper()
	if len(p.reloads) != reloads || len(p.errs) != errs {
		p.t.Errorf("%s: reloads=%d errs=%d (%v), want %d and %d", what, len(p.reloads), len(p.errs), p.errs, reloads, errs)
	}
}

// writeKeepMtime writes content and pins the mtime.
func writeKeepMtime(t *testing.T, path, content string, mtime time.Time) {
	t.Helper()
	writeFile(t, path, content)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func mtimeOf(t *testing.T, path string) time.Time {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.ModTime()
}

// A file that changes (same size, same mtime) while Load runs may have
// been read part way, so that load is not applied. The version that is
// on disk afterwards goes through the settle wait and is applied instead.
// This pins the content hash in the post-load re-check.
func TestWatch_SameSizeSameMtimeChangeDuringLoadIsNotApplied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, fmt.Sprintf(tokenYAMLFmt, "old-token-0000000000"))
	mtime := mtimeOf(t, path)
	first := true
	p := newTestPoller(t, path, func(s string) (*Config, error) {
		c, err := Load(s)
		if first {
			first = false
			writeKeepMtime(t, path, fmt.Sprintf(tokenYAMLFmt, "fin-token-2222222222"), mtime)
		}
		return c, err
	})
	writeKeepMtime(t, path, fmt.Sprintf(tokenYAMLFmt, "mid-token-1111111111"), mtime)
	p.step(2) // first sight, then settled: Load runs and the file changes under it
	p.want(0, 0, "changed during load")
	p.step(3)
	p.want(1, 0, "final version")
	if len(p.reloads) == 1 {
		if tok := p.reloads[0].Auth.Token; tok != "fin-token-2222222222" {
			t.Fatalf("applied token %q, want the one on disk after the load", tok)
		}
	}
}

// When even stat fails (here: the parent directory is not searchable),
// there is nothing to compare, so the watcher stays quiet and picks the
// file up again once stat works.
func TestWatch_StatFailureStaysQuiet(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can search any directory")
	}
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, fmt.Sprintf(tokenYAMLFmt, "old-token-0000000000"))
	mtime := mtimeOf(t, path)
	p := newTestPoller(t, path, nil)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755) //nolint:errcheck // best effort so TempDir can clean up
	p.step(5)
	p.want(0, 0, "parent directory not searchable")
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p.step(5)
	p.want(0, 0, "directory searchable again, file unchanged")
	writeKeepMtime(t, path, fmt.Sprintf(tokenYAMLFmt, "new-token-1111111111"), mtime)
	p.step(3)
	p.want(1, 0, "edit after recovery")
}

// Only the first 16 MiB are hashed. A same-size, same-mtime edit inside
// the cap is seen; one past it is not (growth is still seen: the size
// changes).
func TestWatch_HashCoversFirst16MiBOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.yaml")
	size := int64(maxWatchHashBytes) + 4096
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
	mtime := mtimeOf(t, path)
	p := newTestPoller(t, path, func(string) (*Config, error) { return &Config{}, nil })
	edit := func(off int64) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte{'x'}, off); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	edit(int64(maxWatchHashBytes)) // first byte past the cap
	p.step(4)
	p.want(0, 0, "same-size same-mtime edit past the cap is not seen")
	edit(int64(maxWatchHashBytes) - 1) // last hashed byte
	p.step(4)
	p.want(1, 0, "edit at the last hashed byte is seen")
}
