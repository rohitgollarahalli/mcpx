//go:build unix

package config

import (
	"os"
	"syscall"
)

// openWatchFile opens the config path without blocking so a FIFO swapped in
// after os.Stat returns immediately and is rejected by the post-open f.Stat
// regular-file check. Regular files ignore O_NONBLOCK.
func openWatchFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // operator-supplied config path
}
