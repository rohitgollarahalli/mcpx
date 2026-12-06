package config

import (
	"strings"
	"testing"
)

// An unknown key in mcpx.yaml must fail the load, naming the key and its
// line, so a typo such as deny_toolz cannot silently drop a policy (#82).
func TestLoadRejectsUnknownKeys(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		key  string
		line string
	}{
		{
			name: "top level",
			yaml: `listen: "127.0.0.1:0"
servers:
  - name: a
    url: http://127.0.0.1:1/mcp
inspectoin:
  tool_integrity: warn
`,
			key:  "inspectoin",
			line: "line 5",
		},
		{
			name: "server policy",
			yaml: `servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    policy:
      deny_toolz: [rm]
`,
			key:  "deny_toolz",
			line: "line 5",
		},
		{
			name: "per-client policy",
			yaml: `servers:
  - name: fs
    url: http://localhost:3001
clients:
  ci-bot:
    servers:
      fs:
        allow_tool: [read_file]
`,
			key:  "allow_tool",
			line: "line 8",
		},
		{
			name: "argument rule",
			yaml: `servers:
  - name: fs
    url: http://localhost:3001
    policy:
      tool_rules:
        read_file:
          args:
            path: { prefixx: "/ci/" }
`,
			key:  "prefixx",
			line: "line 8",
		},
		{
			name: "misplaced auth under a server",
			yaml: `servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    auth:
      enabled: true
`,
			key:  "auth",
			line: "line 4",
		},
		{
			name: "yaml-ignored field name",
			yaml: `servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    openapi:
      spec: spec.json
      parsed: {}
`,
			key:  "parsed",
			line: "line 6",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadFromStringErr(tc.yaml)
			if err == nil {
				t.Fatalf("expected unknown key %q to be rejected", tc.key)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.key) || !strings.Contains(msg, tc.line) {
				t.Errorf("error should name key %q and %s, got: %v", tc.key, tc.line, err)
			}
		})
	}
}

// Known keys, durations and an empty document still load as before.
func TestLoadKnownKeysStillWork(t *testing.T) {
	cfg := loadFromString(t, `servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    policy:
      deny_tools: [rm]
`)
	if got := cfg.Servers[0].Policy.DenyTools; len(got) != 1 || got[0] != "rm" {
		t.Errorf("deny_tools not parsed: %v", got)
	}

	// An empty or comment-only file still loads with the defaults, as it
	// did before strict decoding (the decoder reports io.EOF for it).
	for _, doc := range []string{"", "# only a comment\n", "---\n"} {
		cfg, err := loadFromStringErr(doc)
		if err != nil {
			t.Fatalf("empty document %q: %v", doc, err)
		}
		if cfg.Listen != ":8080" {
			t.Errorf("empty document %q: listen = %q, want default", doc, cfg.Listen)
		}
	}
}
