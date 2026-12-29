//go:build unix

package scan

import (
	"os"
	"syscall"
)

// openNoBlock opens read-only without blocking, so a FIFO swapped in for
// the file cannot hang the scan (the caller then rejects non-regular files).
func openNoBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // fixed instruction-file names
}
