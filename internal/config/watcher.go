package config

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"time"
)

// ReloadFunc is invoked with a freshly loaded, validated config
// whenever the watched file changes. If it returns an error, the config
// was not applied: the watcher reports it through the caller's onError
// and tries the file again later, as it does after a load error.
type ReloadFunc func(*Config) error

const defaultWatchInterval = 2 * time.Second

// Watch polls the config file for modifications and calls onReload
// with a freshly validated Config each time the file changes on disk.
// A changed file (by modification time, size or content hash) is loaded
// only after all three have stayed the same for about one interval, so a
// reload follows a save by one to two intervals. A file that keeps
// changing more often than once per interval is not loaded until it stops
// (SIGHUP still reloads it). Only regular files are hashed; a named pipe
// or device is compared by size and modification time.
//
// Polling is used (instead of fsnotify) to preserve mcpx's zero-dependency
// promise. The default interval is 2 seconds when interval <= 0.
//
// Watch blocks until ctx is cancelled. Errors from loading or applying a
// config are reported via onError but do not stop the watcher — a broken
// config should not take down a running gateway. An error that repeats for the
// same file is reported once. Retries back off up to 5 minutes; a new edit is tried once it settles.
func Watch(ctx context.Context, path string, interval time.Duration, onReload ReloadFunc, onError func(error)) {
	if interval <= 0 {
		interval = defaultWatchInterval
	}

	poll := configPoller(path, interval, time.Now, Load, onReload, onError)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}

func configPoller(path string, interval time.Duration, now func() time.Time, load func(string) (*Config, error), onReload ReloadFunc, onError func(error)) func() {
	if interval <= 0 {
		interval = defaultWatchInterval
	}
	last := takeSnapshot(path, snapshot{size: -1})
	// pending holds a changed version seen on an earlier poll, and
	// pendingSince when it was first seen. A version is loaded only once
	// it has stayed unchanged for about one interval of wall time (not
	// just one more poll: after a slow load the ticker can fire twice in
	// quick succession), so a write that pauses for less than that is
	// not applied half done. A version is its mtime, size and content
	// hash, so an edit that keeps the size and lands in the same mtime
	// tick (coarse-timestamp filesystems) is still seen (#196).
	var pending, failed snapshot
	var pendingSince time.Time
	pending.size, failed.size = -1, -1
	settle := interval - interval/10 // allow for ticker jitter
	var failedReason string
	var nextRetry time.Time
	var delay time.Duration
	const maxDelay = 5 * time.Minute

	return func() {
		snap := takeSnapshot(path, last)
		if snap.equal(last) {
			failed.size = -1
			pending.size = -1
			return
		}

		// A save that truncates before writing can be seen as an empty
		// file, which would parse as a valid config with no servers.
		// Wait for content instead of reloading it.
		if snap.size == 0 {
			pending.size = -1
			return
		}

		// Wait until the file has stopped changing for one interval. A
		// script or editor that writes in steps can leave a prefix on
		// disk that is valid YAML on its own (for example, everything
		// before the auth block), and loading it would briefly apply the
		// wrong config.
		if !snap.equal(pending) {
			pending, pendingSince = snap, now()
			return
		}
		if now().Sub(pendingSince) < settle {
			return
		}

		sameFailure := snap.equal(failed)
		start := now()
		if sameFailure && start.Before(nextRetry) {
			return
		}
		cfg, err := load(path)
		// If the file changed while it was being read, the read may
		// have seen a partial write. The new version goes through the
		// settle wait above on a later poll.
		if snap2 := takeSnapshot(path, last); !snap2.equal(snap) {
			return
		}
		// A config that loads but can't be applied is a failure like any
		// other: the running config is still the old one, so try again.
		if err == nil {
			err = onReload(cfg)
		}
		if err != nil {
			if sameFailure {
				delay = min(2*delay, maxDelay)
			} else {
				delay = min(interval, maxDelay)
			}
			if onError != nil && (!sameFailure || err.Error() != failedReason) {
				onError(err)
			}
			failedReason = err.Error()
			nextRetry = start.Add(delay)
			failed = snap
			return
		}
		last = snap
		failed.size = -1
	}
}

// maxWatchHashBytes caps how much of the config file is read to hash it
// on each poll. Config files are a few KiB; the cap only bounds the work
// if the path points at something huge. The 16 MiB figure is borrowed
// from MaxOpenAPISpecBytes (the cap on an OpenAPI document fetched from a
// URL); the config loader itself reads the whole file with no limit. The
// file size is part of the snapshot, so a change past the cap still shows
// as a size change, but a same-size, same-mtime edit past it is missed.
const maxWatchHashBytes = MaxOpenAPISpecBytes

// snapshot identifies one version of the config file. A zero hash marks
// a stat-only snapshot (mtime and size, no content): a readable regular
// file always has a real SHA-256 here, so the two kinds never compare
// equal.
type snapshot struct {
	mod  time.Time
	size int64
	hash [sha256.Size]byte
}

func (a snapshot) equal(b snapshot) bool {
	return a.mod.Equal(b.mod) && a.size == b.size && a.hash == b.hash
}

// takeSnapshot returns the file's mtime, size and, for a regular file, a
// SHA-256 of its first maxWatchHashBytes bytes. A missing file gives the
// zero snapshot: missing files are treated as "unchanged" so that a
// transient rename-during-write (common editor pattern) does not flap.
//
// The path is stat'ed first (following symlinks) and only a regular file
// is opened. Opening a named pipe would block until a writer appears, and
// reading it would take bytes meant for a SIGHUP reload, so a pipe, device
// or other non-regular file is compared by mtime and size only, as before
// #196.
//
// A regular file that exists but cannot be read falls back to the same
// stat-only snapshot. If its mtime and size still match last, nothing
// visible changed, so last is returned (a chmod in place stays quiet).
// Otherwise the stat-only snapshot goes through the normal settle and load
// path, so Load reports the read error through onError once per version.
func takeSnapshot(path string, last snapshot) snapshot {
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return snapshot{}
		}
		// Not even stat works: nothing to compare, report no change.
		return last
	}
	if fi.Mode().IsRegular() {
		if s, err := hashSnapshot(path); err == nil {
			return s
		} else if os.IsNotExist(err) {
			return snapshot{}
		}
	}
	if fi.ModTime().Equal(last.mod) && fi.Size() == last.size {
		return last
	}
	return snapshot{mod: fi.ModTime(), size: fi.Size()}
}

var errNotRegular = errors.New("not a regular file")

func hashSnapshot(path string) (snapshot, error) {
	f, err := os.Open(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return snapshot{}, err
	}
	defer func() { _ = f.Close() }() // read-only; a close error changes nothing
	fi, err := f.Stat()
	if err != nil {
		return snapshot{}, err
	}
	// The path may have been swapped for a pipe or device since the stat
	// in takeSnapshot. Don't read it.
	if !fi.Mode().IsRegular() {
		return snapshot{}, errNotRegular
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxWatchHashBytes)); err != nil {
		return snapshot{}, err
	}
	s := snapshot{mod: fi.ModTime(), size: fi.Size()}
	h.Sum(s.hash[:0])
	return s, nil
}
