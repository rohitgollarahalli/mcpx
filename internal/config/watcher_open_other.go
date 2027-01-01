//go:build !unix

package config

import "os"

func openWatchFile(path string) (*os.File, error) {
	return os.Open(path) //nolint:gosec // operator-supplied config path
}
