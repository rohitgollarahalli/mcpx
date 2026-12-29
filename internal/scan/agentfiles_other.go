//go:build !unix

package scan

import "os"

func openNoBlock(path string) (*os.File, error) {
	return os.Open(path) //nolint:gosec // fixed instruction-file names
}
