package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseClientConfigShapes(t *testing.T) {
	cases := []struct {
		name string
		json string
		want map[string]string // server name -> transport
	}{
		{"claude desktop", `{"mcpServers":{"fs":{"command":"npx","args":["-y","x"]},"remote":{"url":"https://h/mcp"}}}`,
			map[string]string{"fs": "stdio", "remote": "http"}},
		{"vscode mcp.json", `{"servers":{"gh":{"type":"http","url":"https://api/mcp"}},"inputs":[]}`,
			map[string]string{"gh": "http"}},
		{"vscode settings", `{"editor.fontSize":12,"mcp":{"servers":{"py":{"command":"uvx","args":["srv"]}}}}`,
			map[string]string{"py": "stdio"}},
		{"windsurf", `{"mcpServers":{"w":{"serverUrl":"https://w/mcp"}}}`, map[string]string{"w": "http"}},
		{"gemini", `{"theme":"x","mcpServers":{"g":{"httpUrl":"https://g/mcp"}}}`, map[string]string{"g": "http"}},
		{"disabled skipped", `{"mcpServers":{"on":{"command":"a"},"off":{"command":"b","disabled":true}}}`,
			map[string]string{"on": "stdio"}},
		{"claude code projects", `{"mcpServers":{"g":{"command":"a"}},"projects":{"/home/u/app":{"mcpServers":{"db":{"command":"b"}}}}}`,
			map[string]string{"g": "stdio", "app/db": "stdio"}},
		{"no command or url", `{"mcpServers":{"bad":{}}}`, map[string]string{"bad": "unknown"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseClientConfig([]byte(tc.json), "f.json", "Test")
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d servers, want %d: %+v", len(got), len(tc.want), got)
			}
			for _, s := range got {
				if tc.want[s.Name] != s.Transport {
					t.Errorf("%s: transport %q, want %q", s.Name, s.Transport, tc.want[s.Name])
				}
				if s.Source != "f.json" || s.Client != "Test" {
					t.Errorf("%s: source/client not set: %+v", s.Name, s)
				}
			}
		})
	}
}

func TestStripJSONC(t *testing.T) {
	in := `{
  // line comment
  "url": "https://example.com/a//b", /* block
  comment */ "s": "has /* not a comment */ and \" quote and ,} and ,]",
  "list": [1, 2, ],
}`
	var v map[string]any
	if err := json.Unmarshal(stripJSONC([]byte(in)), &v); err != nil {
		t.Fatalf("decode: %v\n%s", err, stripJSONC([]byte(in)))
	}
	if v["url"] != "https://example.com/a//b" {
		t.Errorf("url mangled: %v", v["url"])
	}
	if v["s"] != `has /* not a comment */ and " quote and ,} and ,]` {
		t.Errorf("string mangled: %v", v["s"])
	}
	if l, _ := v["list"].([]any); len(l) != 2 {
		t.Errorf("list = %v", v["list"])
	}
}

func TestStripJSONCTrailingCommaComments(t *testing.T) {
	cases := map[string]string{
		"line comment before brace": `{"a": 1, // comment
}`,
		"line comment before bracket": `{"a": [1, // comment
]}`,
		"block comment before brace":   `{"a": 1, /* comment */}`,
		"block comment before bracket": `{"a": [1, /* comment */ ]}`,
		"mixed comments": `{"a": 1, /* first */ // second
}`,
		"comment runs to closing line": `{"a": [1, // comment
  2, /* last */ ],}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			var v map[string]any
			if err := json.Unmarshal(stripJSONC([]byte(in)), &v); err != nil {
				t.Fatalf("decode: %v\n%s", err, stripJSONC([]byte(in)))
			}
		})
	}
}

func TestStripJSONCBOMAndUnterminatedComment(t *testing.T) {
	var v map[string]any
	if err := json.Unmarshal(stripJSONC([]byte("\xef\xbb\xbf{\"a\": 1}")), &v); err != nil {
		t.Fatalf("BOM not stripped: %v", err)
	}
	if v["a"] != float64(1) {
		t.Fatalf("decoded value = %v", v)
	}
	// An unterminated block comment must not hide a closing brace and
	// make an invalid document parse.
	if json.Valid(stripJSONC([]byte(`{"a": 1, /* never closed }`))) {
		t.Error("unterminated comment should not produce valid JSON")
	}
}

func TestParseClientConfigBOMAndComments(t *testing.T) {
	cfg := "\xef\xbb\xbf{\n  // comment\n  \"servers\": {\n    \"a\": {\n      \"command\": \"echo\",\n      \"args\": [\"x\"], // trailing comma before comment\n    },\n    \"b\": {\n      \"command\": \"echo\",\n      \"args\": [\"x\"], /* trailing comment */\n    },\n  },\n}\n"
	got, err := ParseClientConfig([]byte(cfg), ".vscode/mcp.json", "VS Code")
	if err != nil {
		t.Fatalf("ParseClientConfig: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("servers = %+v", got)
	}
	lines := map[string]int{}
	for _, s := range got {
		lines[s.Name] = s.Line
		if s.Transport != "stdio" {
			t.Errorf("%s transport = %q", s.Name, s.Transport)
		}
	}
	if lines["a"] != 4 || lines["b"] != 8 {
		t.Errorf("server lines = %v, want a=4 b=8", lines)
	}
}

func TestDiscoverUnreadableConfigShowsReasonWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Chdir(dir)
	path := filepath.Join(".vscode", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	const secret = "sk-live-this-is-not-for-output"
	data := `{"servers":{"a":{"command":"echo","env":{"API_KEY":"` + secret + `"}}}} trailing`
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	_, files, err := Discover(nil)
	if err != nil {
		t.Fatal(err)
	}
	var bad *ConfigFile
	for i := range files {
		if files[i].Client == "VS Code" && files[i].Servers == -1 {
			bad = &files[i]
			break
		}
	}
	if bad == nil {
		t.Fatalf("unreadable VS Code config not reported: %+v", files)
	}
	if !strings.Contains(bad.Error, "parsing JSON") {
		t.Errorf("reason = %q, want the parse error", bad.Error)
	}
	if strings.Contains(bad.Error, secret) || strings.Contains(bad.Error, path+":") {
		t.Errorf("reason leaked secret or duplicated path: %q", bad.Error)
	}
	var b strings.Builder
	(&Report{Configs: files}).WriteText(&b, TextOptions{})
	out := b.String()
	if !strings.Contains(out, "unreadable: parsing JSON") {
		t.Errorf("text report missing parse error:\n%s", out)
	}
	if strings.Contains(out, secret) {
		t.Errorf("text report leaked secret:\n%s", out)
	}
	// The error is for the text report only; JSON output stays unchanged.
	jb, err := json.Marshal(ConfigFile{Path: "c.json", Client: "test", Servers: -1, Error: secret})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(jb), secret) || strings.Contains(string(jb), `"error"`) {
		t.Errorf("config JSON changed: %s", jb)
	}
}

func TestDiscoverExplicitPathsDedupes(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "claude_desktop_config.json")
	b := filepath.Join(dir, ".cursor", "mcp.json")
	os.MkdirAll(filepath.Dir(b), 0o755)
	os.WriteFile(a, []byte(`{"mcpServers":{"fs":{"command":"npx","args":["fs"]},"gh":{"command":"npx","args":["gh"]}}}`), 0o644)
	os.WriteFile(b, []byte(`{"mcpServers":{"fs":{"command":"npx","args":["fs"]},"gh":{"command":"npx","args":["gh-fork"]}}}`), 0o644)

	servers, files, err := Discover([]string{a, b, a})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("configs = %+v", files)
	}
	if files[0].Client != "Claude Desktop" || files[1].Client != "Cursor" {
		t.Errorf("clients = %s, %s", files[0].Client, files[1].Client)
	}
	// fs is identical in both and scanned once; the two different "gh"
	// servers are both kept.
	if len(servers) != 3 {
		t.Fatalf("servers = %+v", servers)
	}
	uniqueNames(servers)
	names := map[string]bool{}
	for _, s := range servers {
		if names[s.Name] {
			t.Fatalf("duplicate name %q after uniqueNames", s.Name)
		}
		names[s.Name] = true
	}
	if !names["gh (Claude Desktop)"] || !names["gh (Cursor)"] {
		t.Errorf("names = %v", names)
	}
}

func TestDiscoverExplicitErrors(t *testing.T) {
	if _, _, err := Discover([]string{filepath.Join(t.TempDir(), "missing.json")}); err == nil {
		t.Error("missing explicit config should fail")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{not json`), 0o644)
	if _, _, err := Discover([]string{bad}); err == nil {
		t.Error("invalid explicit config should fail")
	}
}

func TestDiscoverMCPXConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mcpx.yaml")
	os.WriteFile(p, []byte(`listen: ":8080"
servers:
  - name: local
    transport: stdio
    command: echo
  - name: remote
    url: http://localhost:3001
`), 0o644)
	servers, _, err := Discover([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 || servers[0].Transport != "stdio" || servers[1].URL != "http://localhost:3001" {
		t.Fatalf("servers = %+v", servers)
	}
}

func TestDiscoverKeepsOpenAPIBackendsWithDifferentSpecsAndNoURL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mcpx.yaml")
	cfg := `servers:
  - name: notes
    transport: openapi
    openapi:
      spec: http://spec.internal/first.yaml
      allow_http_spec: true
  - name: notes
    transport: openapi
    openapi:
      spec: http://spec.internal/second.yaml
      allow_http_spec: true
`
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	servers, files, err := Discover([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Servers != 2 {
		t.Fatalf("config files = %+v", files)
	}
	if len(servers) != 2 {
		t.Fatalf("different OpenAPI specs with no backend URL were collapsed: %+v", servers)
	}

	seen := map[string]bool{}
	for _, server := range servers {
		if server.Name != "notes" || server.URL != "" || server.Transport != "http" {
			t.Errorf("unexpected discovered server: %+v", server)
		}
		seen[server.OpenAPISpec] = true
	}
	for _, spec := range []string{
		"http://spec.internal/first.yaml",
		"http://spec.internal/second.yaml",
	} {
		if !seen[spec] {
			t.Errorf("spec %q was not retained: %+v", spec, servers)
		}
	}
}

func TestServerJSONOmitsSecrets(t *testing.T) {
	const specURL = "https://spec-user:spec-password@spec.example.test/private/spec.yaml?token=spec-token#secret-fragment"
	s := Server{
		Name:        "x",
		Transport:   "stdio",
		Command:     "c",
		Env:         map[string]string{"TOKEN": "s3cret"},
		Headers:     map[string]string{"Authorization": "Bearer s3cret"},
		OpenAPISpec: specURL,
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"s3cret",
		"spec-password",
		"spec-token",
		"secret-fragment",
		"spec.example.test",
	} {
		if strings.Contains(string(b), secret) {
			t.Errorf("server JSON leaks %q: %s", secret, b)
		}
	}
	if strings.Contains(string(b), specURL) {
		t.Fatalf("server JSON includes the OpenAPI spec URL: %s", b)
	}
}

// #230: two entries with the same URL, where only one sets headers, are two
// servers. Before, the one with headers was dropped and insecure-transport
// was reported at medium instead of high.
func TestDiscoverKeepsSameURLEntryWithHeaders(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	os.WriteFile(a, []byte(`{"mcpServers":{"a":{"url":"http://h.invalid/mcp"}}}`), 0o644)
	os.WriteFile(b, []byte(`{"mcpServers":{"b":{"url":"http://h.invalid/mcp","headers":{"Authorization":"Bearer x-secret-230"}}}}`), 0o644)

	servers, _, err := Discover([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("servers = %+v, want a and b", servers)
	}

	rep, err := Run(context.Background(), Options{Paths: []string{a, b}, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var high bool
	for _, f := range rep.Findings {
		if f.Rule == "insecure-transport" && f.Server == "b" && f.Severity == SevHigh {
			high = true
		}
	}
	if !high {
		t.Errorf("no high insecure-transport finding for b: %+v", rep.Findings)
	}
	var text, js bytes.Buffer
	rep.WriteText(&text, TextOptions{Verbose: true})
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	var sarif bytes.Buffer
	if err := rep.WriteSARIF(&sarif); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"text": text.String(), "json": js.String(), "sarif": sarif.String()} {
		if strings.Contains(out, "x-secret-230") {
			t.Errorf("%s output contains the header value:\n%s", name, out)
		}
	}
}

func TestServerIdentityHeaderNamesNotValues(t *testing.T) {
	base := Server{Transport: "http", URL: "http://h.invalid/mcp"}
	withAuth := base
	withAuth.Headers = map[string]string{"Authorization": "Bearer one"}
	otherValue := base
	otherValue.Headers = map[string]string{"authorization": "Bearer two"}
	if base.identity() == withAuth.identity() {
		t.Error("an entry with headers must not share the identity of one without")
	}
	if withAuth.identity() != otherValue.identity() {
		t.Error("same header names (any case, any value) should still be one server")
	}
	if strings.Contains(withAuth.identity(), "Bearer") {
		t.Error("identity must not include header values")
	}
}
