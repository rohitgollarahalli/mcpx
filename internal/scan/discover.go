package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// Server is one MCP server found in a client or gateway config file.
type Server struct {
	Name      string            `json:"name"`
	Client    string            `json:"client"`         // e.g. "Claude Desktop", "Cursor", "mcpx"
	Source    string            `json:"source"`         // config file the server came from
	Line      int               `json:"line,omitempty"` // 1-based line of the server entry in Source, when known
	Transport string            `json:"transport"`      // "stdio" or "http"
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Env       map[string]string `json:"-"` // never serialized: often holds credentials
	Dir       string            `json:"-"`
	CleanEnv  bool              `json:"-"` // stdio: start from a minimal environment
	EnvAllow  []string          `json:"-"` // stdio: extra variables kept when CleanEnv is set
	URL       string            `json:"url,omitempty"`
	// OpenAPISpec is retained for config-only checks; it may contain URL secrets.
	OpenAPISpec string            `json:"-"`
	Headers     map[string]string `json:"-"` // never serialized: often holds credentials
	// Skip, when set, explains why the server cannot be scanned (an
	// unsupported transport, say). It is reported instead of connected to.
	Skip string `json:"skip,omitempty"`
}

// Target is a short human-readable description of what the server runs or
// connects to.
func (s Server) Target() string {
	if s.Transport == "stdio" {
		return strings.TrimSpace(redactArg(s.Command) + " " + strings.Join(redactArgsFor(s.Command, s.Args), " "))
	}
	return redactURL(s.URL)
}

// identity is used to de-duplicate a server that several clients configure
// identically: it is scanned once.
func (s Server) identity() string {
	if s.Transport == "stdio" {
		// Env is part of the identity: the same command with a different
		// environment (another account, another flag) may expose other tools.
		env := make([]string, 0, len(s.Env))
		for k, v := range s.Env {
			env = append(env, k+"="+v)
		}
		sort.Strings(env)
		return "stdio\x00" + s.Dir + "\x00" + s.Command + "\x00" + strings.Join(s.Args, "\x00") + "\x00\x00" + strings.Join(env, "\x00")
	}
	// Header names (never their values) are part of the identity too: an
	// entry that sends Authorization must not be dropped behind one with the
	// same URL and no headers, or insecure-transport rates the wrong one.
	id := "http\x00" + s.URL + "\x00headers\x00" + headerNames(s.Headers)
	if s.OpenAPISpec != "" {
		id += "\x00openapi-spec\x00" + s.OpenAPISpec
	}
	return id
}

// headerNames lists the header names, lower-cased (HTTP header names are
// case-insensitive), sorted and without duplicates.
func headerNames(h map[string]string) string {
	seen := make(map[string]bool, len(h))
	names := make([]string, 0, len(h))
	for k := range h {
		k = strings.ToLower(strings.TrimSpace(k))
		if !seen[k] {
			seen[k] = true
			names = append(names, k)
		}
	}
	sort.Strings(names)
	return strings.Join(names, "\x00")
}

// ConfigFile is a client config location that was checked during discovery.
type ConfigFile struct {
	Path    string `json:"path"`
	Client  string `json:"client"`
	Servers int    `json:"servers"`
	// Error is why the config could not be read or parsed. It is shown in
	// the text report only, so JSON and SARIF output stay unchanged.
	Error string `json:"-"`
}

type candidate struct {
	client string
	path   string
}

// knownConfigs lists the config files of popular MCP clients, relative to
// the user's home/config directories and the current working directory.
func knownConfigs() []candidate {
	var c []candidate
	home, _ := os.UserHomeDir()
	cfgDir, _ := os.UserConfigDir() // ~/.config, ~/Library/Application Support, or %AppData%
	cwd, _ := os.Getwd()
	add := func(client string, parts ...string) {
		for _, p := range parts {
			if p == "" {
				return
			}
		}
		c = append(c, candidate{client: client, path: filepath.Join(parts...)})
	}
	add("Claude Desktop", cfgDir, "Claude", "claude_desktop_config.json")
	add("Claude Code", home, ".claude.json")
	add("Claude Code", cwd, ".mcp.json")
	add("Cursor", home, ".cursor", "mcp.json")
	add("Cursor", cwd, ".cursor", "mcp.json")
	add("VS Code", cfgDir, "Code", "User", "mcp.json")
	add("VS Code", cwd, ".vscode", "mcp.json")
	add("Windsurf", home, ".codeium", "windsurf", "mcp_config.json")
	add("Gemini CLI", home, ".gemini", "settings.json")
	add("Cline", cfgDir, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json")
	add("mcpx", cwd, "mcpx.yaml")
	return c
}

// Discover loads servers from the given paths, or from every known MCP
// client config on this machine when paths is empty. Missing auto-discovered
// files are skipped silently; a missing or unparsable explicit path is an
// error. Servers configured identically in several places are returned once.
func Discover(paths []string) ([]Server, []ConfigFile, error) {
	explicit := len(paths) > 0
	var cands []candidate
	if explicit {
		for _, p := range paths {
			cands = append(cands, candidate{client: clientForPath(p), path: p})
		}
	} else {
		cands = knownConfigs()
	}

	var (
		servers []Server
		files   []ConfigFile
		seen    = map[string]bool{}
		seenCfg = map[string]bool{}
	)
	for _, cand := range cands {
		abs, err := filepath.Abs(cand.path)
		if err == nil {
			if seenCfg[abs] {
				continue
			}
			seenCfg[abs] = true
		}
		found, err := loadFile(cand.path, cand.client)
		if err != nil {
			if !explicit && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if explicit {
				return nil, nil, err
			}
			// A broken auto-discovered file should not abort the scan.
			msg := err.Error()
			if rest, ok := strings.CutPrefix(msg, cand.path+": "); ok {
				msg = rest
			}
			files = append(files, ConfigFile{Path: cand.path, Client: cand.client, Servers: -1, Error: msg})
			continue
		}
		files = append(files, ConfigFile{Path: cand.path, Client: cand.client, Servers: len(found)})
		for _, s := range found {
			if seen[s.identity()] {
				continue
			}
			seen[s.identity()] = true
			servers = append(servers, s)
		}
	}
	return servers, files, nil
}

// clientForPath guesses which client an explicitly named config belongs to.
func clientForPath(p string) string {
	lp := strings.ToLower(filepath.ToSlash(p))
	switch {
	case strings.HasSuffix(lp, ".yaml"), strings.HasSuffix(lp, ".yml"):
		return "mcpx"
	case strings.Contains(lp, "claude_desktop"):
		return "Claude Desktop"
	case strings.Contains(lp, ".cursor/"):
		return "Cursor"
	case strings.Contains(lp, ".vscode/"), strings.Contains(lp, "/code/user/"):
		return "VS Code"
	case strings.Contains(lp, "windsurf"):
		return "Windsurf"
	case strings.Contains(lp, ".gemini/"):
		return "Gemini CLI"
	case strings.HasSuffix(lp, ".claude.json"), strings.HasSuffix(lp, ".mcp.json"):
		return "Claude Code"
	}
	return "config"
}

func loadFile(path, client string) ([]Server, error) {
	if client == "mcpx" {
		return loadMCPXConfig(path)
	}
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, err
	}
	servers, err := ParseClientConfig(data, path, client)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return servers, nil
}

// loadMCPXConfig scans the backends of an mcpx gateway config directly.
func loadMCPXConfig(path string) ([]Server, error) {
	cfg, err := config.LoadSkippingSpecURLs(path) // scan skips openapi backends anyway
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) && pathErr.Path == path {
			return nil, err
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []Server
	for _, sc := range cfg.Servers {
		s := Server{Name: sc.Name, Client: "mcpx", Source: path}
		switch sc.Transport {
		case "stdio":
			s.Transport = "stdio"
			s.Command, s.Args, s.Env, s.Dir = sc.Command, sc.Args, sc.Env, sc.WorkDir
			s.CleanEnv, s.EnvAllow = sc.InheritEnv != nil && !*sc.InheritEnv, sc.EnvAllow
		case "openapi":
			s.Transport = "http"
			if sc.OpenAPI != nil {
				s.OpenAPISpec = sc.OpenAPI.Spec
			}
			// Headers go on every upstream REST call; insecure-transport needs them to rate an
			// http:// `url` that carries credentials as high. They are never serialized.
			s.URL, s.Headers = sc.URL, sc.Headers
			s.Skip = "openapi backends are generated by mcpx from a spec you control"
		default:
			s.Transport = "http"
			s.URL, s.Headers = sc.URL, sc.Headers
			if sc.TLS != nil {
				s.Skip = "backend TLS/mTLS settings are not supported by scan yet"
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// clientEntry is the union of the server shapes used by MCP clients.
type clientEntry struct {
	Command   string            `json:"command"`
	Args      []string          `json:"args"`
	Env       map[string]string `json:"env"`
	Cwd       string            `json:"cwd"`
	URL       string            `json:"url"`
	ServerURL string            `json:"serverUrl"` // Windsurf
	HTTPURL   string            `json:"httpUrl"`   // Gemini CLI
	Type      string            `json:"type"`
	Transport string            `json:"transport"`
	Headers   map[string]string `json:"headers"`
	Disabled  bool              `json:"disabled"`
}

// ParseClientConfig extracts MCP servers from a client's JSON (or JSONC)
// config. It understands the "mcpServers" map (Claude, Cursor, Windsurf,
// Gemini, Cline), the "servers" map (VS Code mcp.json), VS Code's
// "mcp.servers" settings key, and Claude Code's per-project servers in
// ~/.claude.json. Disabled servers are ignored.
func ParseClientConfig(data []byte, source, client string) ([]Server, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(stripJSONC(data), &root); err != nil {
		return nil, fmt.Errorf("parsing JSON: %w", err)
	}

	lines := keyLines(data)
	var out []Server
	addMap := func(raw json.RawMessage, prefix string, path ...string) error {
		if len(raw) == 0 {
			return nil
		}
		var m map[string]clientEntry
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("parsing server map: %w", err)
		}
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			e := m[n]
			if e.Disabled {
				continue
			}
			srv := entryToServer(prefix+n, e, source, client)
			srv.Line = lines.line(append(path[:len(path):len(path)], n)...)
			out = append(out, srv)
		}
		return nil
	}

	if err := addMap(root["mcpServers"], "", "mcpServers"); err != nil {
		return nil, err
	}
	if err := addMap(root["servers"], "", "servers"); err != nil {
		return nil, err
	}
	if raw, ok := root["mcp"]; ok {
		var mcp struct {
			Servers json.RawMessage `json:"servers"`
		}
		if json.Unmarshal(raw, &mcp) == nil {
			if err := addMap(mcp.Servers, "", "mcp", "servers"); err != nil {
				return nil, err
			}
		}
	}
	// Claude Code keeps per-project servers under projects.<path>.mcpServers.
	if raw, ok := root["projects"]; ok {
		var projects map[string]struct {
			MCPServers json.RawMessage `json:"mcpServers"`
		}
		if json.Unmarshal(raw, &projects) == nil {
			keys := make([]string, 0, len(projects))
			for k := range projects {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if err := addMap(projects[k].MCPServers, filepath.Base(k)+"/", "projects", k, "mcpServers"); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

func entryToServer(name string, e clientEntry, source, client string) Server {
	s := Server{Name: name, Client: client, Source: source}
	url := firstNonEmpty(e.URL, e.ServerURL, e.HTTPURL)
	switch {
	case e.Command != "":
		s.Transport = "stdio"
		s.Command, s.Args, s.Env, s.Dir = e.Command, e.Args, e.Env, e.Cwd
	case url != "":
		// Streamable HTTP. Servers on the deprecated HTTP+SSE transport
		// (type "sse") often answer it too; when they do not, the
		// connection error is reported for that server.
		s.Transport = "http"
		s.URL, s.Headers = url, e.Headers
	default:
		s.Transport = "unknown"
		s.Skip = "no command or url in config"
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// skipBlockComment returns the index of the '/' closing a /* */ comment that
// starts at data[i], and whether the comment was closed.
func skipBlockComment(data []byte, i int) (int, bool) {
	for j := i + 2; j+1 < len(data); j++ {
		if data[j] == '*' && data[j+1] == '/' {
			return j + 1, true
		}
	}
	return len(data) - 1, false
}

// skipSpaceAndComments advances over whitespace, which may contain // and /* */
// comments. ok is false when a block comment is never closed.
func skipSpaceAndComments(data []byte, j int) (int, bool) {
	for j < len(data) {
		switch {
		case data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r':
			j++
		case data[j] == '/' && j+1 < len(data) && data[j+1] == '/':
			j += 2
			for j < len(data) && data[j] != '\n' && data[j] != '\r' {
				j++
			}
		case data[j] == '/' && j+1 < len(data) && data[j+1] == '*':
			end, closed := skipBlockComment(data, j)
			if !closed {
				return len(data), false
			}
			j = end + 1
		default:
			return j, true
		}
	}
	return j, true
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// stripJSONC removes a leading UTF-8 byte order mark, // and /* */ comments
// and trailing commas so VS Code style JSONC files decode with encoding/json.
// String contents are preserved.
func stripJSONC(data []byte) []byte {
	data = bytes.TrimPrefix(data, utf8BOM)
	var out bytes.Buffer
	out.Grow(len(data))
	inStr, esc := false, false
	for i := 0; i < len(data); i++ {
		ch := data[i]
		if inStr {
			out.WriteByte(ch)
			switch {
			case esc:
				esc = false
			case ch == '\\':
				esc = true
			case ch == '"':
				inStr = false
			}
			continue
		}
		switch {
		case ch == '"':
			inStr = true
			out.WriteByte(ch)
		case ch == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			if i < len(data) {
				out.WriteByte('\n')
			}
		case ch == '/' && i+1 < len(data) && data[i+1] == '*':
			end, _ := skipBlockComment(data, i)
			// Replace the comment with whitespace so tokens on either side
			// cannot merge, and keep its line breaks.
			out.WriteByte(' ')
			for _, b := range data[i : end+1] {
				if b == '\n' {
					out.WriteByte('\n')
				}
			}
			i = end
		case ch == ',':
			// Drop the comma if the next significant byte, after comments,
			// closes a container.
			j, ok := skipSpaceAndComments(data, i+1)
			if ok && j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
			out.WriteByte(ch)
		default:
			out.WriteByte(ch)
		}
	}
	return out.Bytes()
}

// keyLineIndex maps an object-key path in a JSON/JSONC file to its line.
type keyLineIndex map[string]int

const ambiguousLine = -1

// line returns the 1-based line of the key at path (for example
// "mcpServers", "name"), or 0 when it is absent or defined more than once.
// A wrong line is worse than none, so ambiguity yields 0.
func (m keyLineIndex) line(path ...string) int {
	if l := m[strings.Join(path, "\x00")]; l > 0 {
		return l
	}
	return 0
}

// keyLines records the line of every object key at most four levels deep
// (enough for projects.<path>.mcpServers.<name>), keyed by its full path
// from the root, so a lookup only matches the exact location. It skips
// comments and string contents and stops quietly on malformed input.
func keyLines(data []byte) keyLineIndex {
	s := &lineScanner{data: bytes.TrimPrefix(data, utf8BOM), line: 1, keys: keyLineIndex{}}
	s.value([]string{})
	return s.keys
}

type lineScanner struct {
	data []byte
	i    int
	line int
	keys keyLineIndex
}

func (s *lineScanner) skipSpace() {
	for s.i < len(s.data) {
		switch c := s.data[s.i]; {
		case c == '\n':
			s.line++
			s.i++
		case c == ' ' || c == '\t' || c == '\r':
			s.i++
		case c == '/' && s.i+1 < len(s.data) && s.data[s.i+1] == '/':
			for s.i < len(s.data) && s.data[s.i] != '\n' {
				s.i++
			}
		case c == '/' && s.i+1 < len(s.data) && s.data[s.i+1] == '*':
			for s.i += 2; s.i+1 < len(s.data) && (s.data[s.i] != '*' || s.data[s.i+1] != '/'); s.i++ {
				if s.data[s.i] == '\n' {
					s.line++
				}
			}
			s.i += 2
		default:
			return
		}
	}
}

// str reads the string starting at the opening quote and returns its value.
func (s *lineScanner) str() (string, bool) {
	start := s.i
	for s.i++; s.i < len(s.data) && s.data[s.i] != '"'; s.i++ {
		switch s.data[s.i] {
		case '\\':
			s.i++
		case '\n':
			s.line++
		}
	}
	if s.i >= len(s.data) {
		return "", false
	}
	s.i++
	var v string
	if json.Unmarshal(s.data[start:s.i], &v) != nil {
		return "", false
	}
	return v, true
}

// value scans one JSON value. path is nil below the tracked depth.
func (s *lineScanner) value(path []string) {
	s.skipSpace()
	if s.i >= len(s.data) {
		return
	}
	switch s.data[s.i] {
	case '{':
		s.i++
		for {
			s.skipSpace()
			if s.i >= len(s.data) {
				return
			}
			switch s.data[s.i] {
			case '}':
				s.i++
				return
			case ',':
				s.i++
				continue
			case '"':
			default:
				s.i = len(s.data) // malformed: give up
				return
			}
			keyLine := s.line
			key, ok := s.str()
			if !ok {
				s.i = len(s.data)
				return
			}
			s.skipSpace()
			if s.i >= len(s.data) || s.data[s.i] != ':' {
				s.i = len(s.data)
				return
			}
			s.i++
			var child []string
			if path != nil && len(path) < 4 {
				child = append(path[:len(path):len(path)], key)
				k := strings.Join(child, "\x00")
				if _, dup := s.keys[k]; dup {
					s.keys[k] = ambiguousLine
				} else {
					s.keys[k] = keyLine
				}
			}
			s.value(child)
		}
	case '[':
		s.i++
		for {
			s.skipSpace()
			if s.i >= len(s.data) {
				return
			}
			switch s.data[s.i] {
			case ']':
				s.i++
				return
			case ',':
				s.i++
				continue
			}
			before := s.i
			s.value(nil)
			if s.i == before {
				s.i = len(s.data)
				return
			}
		}
	case '"':
		if _, ok := s.str(); !ok {
			s.i = len(s.data)
		}
	default: // number, true, false, null
		for s.i < len(s.data) && !strings.ContainsRune(",]} \t\r\n/", rune(s.data[s.i])) {
			s.i++
		}
	}
}
