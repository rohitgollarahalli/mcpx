package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every base image in a Dockerfile must be pinned by digest, with the tag kept
// for readers: image:tag@sha256:<64 hex>. A tag alone can move (#112).
var pinnedFrom = regexp.MustCompile(`^FROM\s+(--platform=\S+\s+)?\S+:[^@\s]+@sha256:[0-9a-f]{64}(\s+AS\s+\S+)?$`)

func TestDockerfileBaseImagesPinnedByDigest(t *testing.T) {
	for _, name := range []string{"Dockerfile", "Dockerfile.release"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", name))
			if err != nil {
				t.Fatal(err)
			}
			froms := 0
			stages := map[string]bool{}
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if !strings.HasPrefix(line, "FROM ") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) == 4 && strings.EqualFold(fields[2], "AS") {
					stages[fields[3]] = true
				}
				if stages[fields[1]] { // FROM <earlier stage>
					continue
				}
				froms++
				if !pinnedFrom.MatchString(line) {
					t.Errorf("base image not pinned as image:tag@sha256:<digest>: %q", line)
				}
			}
			if froms == 0 {
				t.Fatalf("no FROM line found in %s", name)
			}
		})
	}
}
