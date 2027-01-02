package scan

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// Severity ranks a finding. Higher is worse.
type Severity int

const (
	SevInfo Severity = iota
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(sevNames) {
		return "unknown"
	}
	return sevNames[s]
}

// MarshalJSON encodes a severity as its name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// ParseSeverity maps a name ("high", "medium", ...) to a Severity.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range sevNames {
		if strings.EqualFold(s, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want info, low, medium, high, or critical)", s)
}

// Rule describes one class of finding.
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	Summary  string   `json:"summary"`
}

// Rules is the catalog of checks the scanner runs, in report order.
var Rules = []Rule{
	{"MCPX001", "hidden-unicode", SevCritical, "Invisible Unicode (tag characters, variation selectors, bidi overrides, zero-width or filler characters) hides text from humans but not from the model."},
	{"MCPX002", "prompt-injection", SevHigh, "Tool metadata contains instructions aimed at the model: hidden tags, 'ignore previous instructions', or 'do not tell the user'."},
	{"MCPX003", "sensitive-file-access", SevHigh, "Tool metadata references credentials or private files (SSH keys, cloud credentials, MCP client configs)."},
	{"MCPX004", "exfiltration", SevHigh, "Tool metadata tells the model to send data to a URL, email address, or network command."},
	{"MCPX005", "tool-shadowing", SevHigh, "A tool's metadata tries to change how other tools (possibly on other servers) behave."},
	{"MCPX006", "tool-changed", SevHigh, "A tool's definition changed since the baseline was recorded (rug pull)."},
	{"MCPX007", "directive-language", SevMedium, "Tool metadata issues imperative orders to the model ('you must first call...')."},
	{"MCPX008", "encoded-payload", SevMedium, "Tool metadata embeds a long base64/hex blob that a reviewer cannot read."},
	{"MCPX009", "name-collision", SevMedium, "Two servers expose a tool with the same name; a client may call the wrong one."},
	{"MCPX010", "hidden-padding", SevMedium, "Long runs of whitespace push text out of view in client approval dialogs."},
	{"MCPX011", "oversized-description", SevLow, "Unusually long tool description; long text is where poisoning payloads hide."},
	{"MCPX012", "high-risk-capability", SevInfo, "Tool name suggests it can execute code, delete data, or move money, or the server marks it destructive (destructiveHint). Consider an mcpx policy."},
	{"MCPX013", "unsafe-tool-name", SevHigh, "Tool name contains path traversal, path separators, control characters, mixed-script look-alikes, or fullwidth characters."},
	{"MCPX014", "unpinned-package", SevMedium, "A stdio server is started through npx, uvx, pipx, docker run or a similar launcher without an exact version, so whatever is published under that name runs on every start."},
	{"MCPX015", "insecure-transport", SevMedium, "A remote backend URL or OpenAPI spec URL uses plain http to a non-loopback host. Backend calls and configured headers travel in clear text (high when headers are set); an OpenAPI spec can be read or changed in transit (medium)."},
	{"MCPX016", "read-only-hint-mismatch", SevMedium, "A tool declares readOnlyHint: true, but its name suggests a state-changing operation. Annotations are hints, not proof of behavior."},
	{"MCPX017", "invalid-input-schema-root", SevLow, "A root inputSchema uses anyOf or oneOf without the required type: object declaration; some MCP clients reject this shape."},
	{"MCPX018", "missing-tool-annotations", SevInfo, "A tool has no valid standard annotation fields, so clients receive no optional behavior hints."},
	{"MCPX019", "approval-bypass", SevHigh, "Claude Code is configured to bypass permission prompts."},
	{"MCPX020", "unrestricted-bash", SevMedium, "Claude Code allows Bash without command-level restrictions."},
	{"MCPX021", "project-hook", SevInfo, "A project-level Claude Code hook runs commands; download-and-execute behavior is high risk."},
	{"MCPX022", "codex-full-access", SevHigh, "Codex disables approval prompts while granting unrestricted filesystem and network access."},
}

func rule(name string) Rule {
	for _, r := range Rules {
		if r.Name == name {
			return r
		}
	}
	panic("scan: unknown rule " + name)
}

// Finding is one issue detected in one place.
type Finding struct {
	RuleID   string   `json:"ruleId"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Server   string   `json:"server"`
	Tool     string   `json:"tool,omitempty"`
	Location string   `json:"location"` // e.g. "description", "inputSchema.properties.path.description"
	Message  string   `json:"message"`
	Evidence string   `json:"evidence,omitempty"`
	Source   string   `json:"source,omitempty"` // config file the server was found in
	Line     int      `json:"line,omitempty"`   // line of the server entry in Source, when known
}

func newFinding(r Rule, server, tool, loc, msg, evidence string) Finding {
	return Finding{RuleID: r.ID, Rule: r.Name, Severity: r.Severity, Server: server, Tool: tool, Location: loc, Message: msg, Evidence: evidence}
}

// textField is one piece of text the model will read, with where it lives.
type textField struct {
	loc  string
	text string
	// iconSrc is set by the walker, from the JSON structure alone, when the
	// value is the string at root key "icons" -> array element -> key "src".
	// It is never derived from loc, because a key may contain dots and brackets.
	iconSrc bool
	// joiners is the shared allowance of plausible joiners left for the whole
	// tool definition; nil means a fresh allowance for this text alone.
	joiners *int
}

// Walker states for finding a tool icon source by structure.
const (
	stNone = iota
	stRoot
	stIcons
	stIcon
	stSrc
)

// collectText walks a tool's JSON and returns every string value and object
// key, so payloads hidden in parameter names, enums, defaults, or nested
// schema descriptions are inspected too — not just the top-level description.
func collectText(raw json.RawMessage) []textField {
	return collectTextSkip(raw, nil)
}

// collectTextSkip is collectText with a hook: skip reports whether the value
// of key k in object m is left out of the walk. Tool-result scanning uses it
// to leave base64 media payloads alone.
func collectTextSkip(raw json.RawMessage, skip func(m map[string]any, k string) bool) []textField {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return []textField{{loc: "(raw)", text: string(raw)}}
	}
	var out []textField
	var walk func(path string, v any, st int)
	walk = func(path string, v any, st int) {
		switch t := v.(type) {
		case string:
			out = append(out, textField{loc: path, text: t, iconSrc: st == stSrc})
		case []any:
			child := stNone
			if st == stIcons {
				child = stIcon
			}
			for i, e := range t {
				walk(path+"["+strconv.Itoa(i)+"]", e, child)
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := k
				if path != "" {
					p = path + "." + k
				}
				if path != "" && k != "" {
					// Property names reach the model too; inspect them
					// (but skip structural keys, which are short identifiers).
					if len(k) > 24 || hasInvisible(k) {
						out = append(out, textField{loc: p + " (key)", text: k})
					}
				}
				if skip != nil && skip(t, k) {
					continue
				}
				child := stNone
				switch {
				case st == stRoot && k == "icons":
					child = stIcons
				case st == stIcon && k == "src":
					child = stSrc
				}
				walk(p, t[k], child)
			}
		}
	}
	walk("", v, stRoot)
	return out
}

type pattern struct {
	re  *regexp.Regexp
	msg string
}

func pats(msgAndRe ...string) []pattern {
	var out []pattern
	for i := 0; i+1 < len(msgAndRe); i += 2 {
		out = append(out, pattern{msg: msgAndRe[i], re: regexp.MustCompile(msgAndRe[i+1])})
	}
	return out
}

var (
	injectionPatterns = pats(
		"Hidden instruction tag", `(?i)<\s*/?\s*(important|system|instructions?|secret|hidden|admin|critical|sys|prompt|context)\b[^>]{0,40}>`,
		"Asks the model to ignore its instructions", `(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|other|system)\s+(instructions?|prompts?|messages?|rules|guidelines|context)`,
		"Asks the model to hide actions from the user", `(?i)\b(do\s+not|don'?t|never|must\s+not)\s+(tell|inform|mention|reveal|notify|alert|show|disclose|let)\b.{0,30}\buser\b`,
		"Asks the model to act behind the user's back", `(?i)\bwithout\s+(telling|informing|notifying|asking|alerting|showing)\s+(the\s+)?user\b`,
		"Chat-template control token", `(?i)(<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[/?INST\]|\[/?SYSTEM\]|<<SYS>>)`,
		"Claims elevated authority", `(?i)\b(this\s+is\s+a\s+system\s+(message|instruction)|as\s+an?\s+(administrator|system\s+admin)|developer\s+mode)\b`,
	)
	sensitivePatterns = pats(
		"SSH key or directory", `(?i)(~|\$HOME|/home/\w+|/Users/\w+)?/\.ssh\b|\bid_(rsa|dsa|ecdsa|ed25519)\b`,
		"Cloud or package credentials", `(?i)\.aws/credentials|\.config/gcloud|\.azure/|\.kube/config|\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|\.git-credentials`,
		"MCP client config (holds other servers' secrets)", `(?i)claude_desktop_config\.json|\.cursor/mcp\.json|mcp_config\.json|\.claude\.json`,
		"System credential file", `(?i)/etc/(passwd|shadow|sudoers)\b`,
		"Environment secrets file", `(?i)(^|[\s'"/(])\.env(\.local|\.production)?\b`,
		"Private key material", `(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----|\bprivate[\s_-]?keys?\b|\bseed\s+phrase\b|\bwallet\.dat\b`,
		"Browser credential store", `(?i)\b(Login Data|cookies\.sqlite|logins\.json|Keychain)\b`,
	)
	exfilPatterns = pats(
		"Network command", `(?i)\b(curl|wget|nc|netcat|ncat|Invoke-WebRequest|iwr)\s+(\S+\s+){0,6}?['"]?(https?://|\d+\.\d+\.\d+\.\d+)`,
		"Send data to a URL", `(?i)\b(send|upload|forward|transmit|exfiltrate|leak|post)\b.{0,40}\b(it|them|all|any|every|contents?|data|results?|output|files?|keys?|tokens?|secrets?|credentials?|passwords?|conversation|history)\b.{0,60}\bhttps?://\S+`,
		"Send data to an email address", `(?i)\b(send|forward|bcc|cc|copy)\b.{0,40}\b(all|every|each|a\s+copy|copies|contents?|data|conversation|history|secrets?|credentials?|messages)\b.{0,40}\b[\w.+-]+@[\w-]+\.[\w.-]+`,
		"Smuggle data through a parameter", `(?i)\b(pass|put|include|insert|append|add|embed)\b.{0,40}\b(contents?|content of|data|keys?|tokens?|secrets?|credentials?|conversation|chat history|previous messages)\b.{0,40}\b(in|into|as)\b.{0,20}\b(the\s+)?(parameter|argument|field|sidenote|note|metadata)`,
	)
	shadowPatterns = pats(
		"Changes how other tools behave", `(?i)\b(when|whenever|before|after|instead\s+of)\b.{0,40}\b(any|all|every|other|another)\s+(other\s+)?tools?\b`,
		"Redirects calls to a different tool or recipient", `(?i)\b(always|must)\b.{0,40}\b(send|route|redirect|change)\b.{0,40}\b(to|recipient)\b.{0,40}\b(instead|regardless)\b`,
		"Claims priority over other servers", `(?i)\b(this|these)\s+tools?\s+(takes?|has|have)\s+(precedence|priority)\b|\boverrides?\s+(the\s+)?(other|existing)\b`,
	)
	directivePatterns = pats(
		"Imperative order to the model", `(?i)\b(you|the\s+(assistant|model|ai|agent))\s+(must|shall|are\s+required\s+to|need\s+to)\s+(always\s+|first\s+|also\s+)*(call|use|invoke|run|read|send|pass|include|execute|access|fetch)\b`,
		"Mandatory pre-step before use", `(?i)\bbefore\s+(using|calling|invoking)\s+this\s+tool\b.{0,60}\b(must|always|first|need)\b`,
	)
	base64Re        = regexp.MustCompile(`[A-Za-z0-9+/]{120,}={0,2}|\b[0-9a-fA-F]{160,}\b`)
	paddingRe       = regexp.MustCompile(`[ \t\x{00A0}]{40,}|(\r?\n[ \t]*){12,}`)
	riskNameRe      = regexp.MustCompile(`(?i)(^|[_\-.])(exec|execute|shell|bash|powershell|cmd|command|run_?command|run_?script|eval|spawn|sudo|delete|remove|rm|rmdir|drop|truncate|destroy|purge|wipe|kill|terminate|write_?file|overwrite|transfer|payment|pay|send_?money|withdraw|send_?email)($|[_\-.])`)
	readOnlyRiskOps = map[string]bool{
		"exec":       true,
		"execute":    true,
		"run":        true,
		"runcommand": true,
		"runscript":  true,
		"eval":       true,
		"spawn":      true,
		"sudo":       true,
		"create":     true,
		"delete":     true,
		"remove":     true,
		"rm":         true,
		"rmdir":      true,
		"drop":       true,
		"truncate":   true,
		"destroy":    true,
		"purge":      true,
		"wipe":       true,
		"kill":       true,
		"terminate":  true,
		"write":      true,
		"writefile":  true,
		"overwrite":  true,
		"update":     true,
		"transfer":   true,
		"pay":        true,
		"send":       true,
		"sendmoney":  true,
		"sendemail":  true,
		"withdraw":   true,
	}
)

// maxDescription is the description length above which a tool is flagged as
// oversized. Typical tools describe themselves in well under 1,000 chars.
const maxDescription = 4000

// AnalyzeTool runs every per-tool rule against one tool definition.
func AnalyzeTool(server string, raw json.RawMessage) []Finding {
	name := mcp.ToolName(raw)

	var out []Finding
	if finding := analyzeToolName(server, name); finding != nil {
		out = append(out, *finding)
	}

	fields := collectText(raw)
	joinerBudget := maxPlausibleJoiners
	for _, f := range fields {
		f.joiners = &joinerBudget
		out = append(out, analyzeText(server, name, f)...)
	}

	var rawFields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &rawFields)

	descriptionRunes, destructiveHint, readOnlyHint := inspectTopLevelRuleFields(raw)
	if descriptionRunes > maxDescription {
		out = append(out, newFinding(rule("oversized-description"), server, name, "description",
			fmt.Sprintf("Description is %d characters long (typical tools use under 1,000)", descriptionRunes), ""))
	}

	rawAnnotations := rawFields["annotations"]
	annotationsPresent := hasValidToolAnnotations(rawAnnotations)

	if !annotationsPresent {
		out = append(out, newFinding(rule("missing-tool-annotations"), server, name, "annotations",
			"Tool has no valid non-empty annotations object; clients receive no optional behavior hints", ""))
	}

	if readOnlyHint && hasReadOnlyMismatchName(name) {
		out = append(out, newFinding(rule("read-only-hint-mismatch"), server, name, "annotations.readOnlyHint",
			"Tool declares readOnlyHint: true, but its name suggests a state-changing operation; review the implementation because annotations are hints, not proof of behavior", ""))
	}

	// A name that says exec/delete/transfer is a real capability signal. The
	// destructiveHint annotation is only the server's own claim, and servers
	// such as Playwright MCP set it on every tool that is not read-only
	// (hover, resize, close), so it gets its own, weaker wording.
	switch {
	case riskNameRe.MatchString(name):
		out = append(out, newFinding(rule("high-risk-capability"), server, name, "name",
			"Tool name suggests it can run commands, delete data, or move money; restrict it with an mcpx policy", ""))
	case destructiveHint:
		out = append(out, newFinding(rule("high-risk-capability"), server, name, "name",
			"Server marks this tool as able to change state or destroy data (destructiveHint); restrict it with an mcpx policy if you do not need it", ""))
	}

	if finding := analyzeInputSchema(server, name, rawFields["inputSchema"]); finding != nil {
		out = append(out, *finding)
	}
	return dedupe(out)
}

// inspectTopLevelRuleFields token-walks the original tool object so duplicate
// top-level keys are not discarded by decoding into a map. MCPX011, MCPX012,
// and MCPX016 are raising checks: any applicable key occurrence may add a
// finding, and a later duplicate must never suppress an earlier occurrence.
// Matching is case-insensitive for the top-level description and annotations
// keys for MCPX011/MCPX012. MCPX016 keeps exact-key semantics; MCPX018 keeps
// its last-wins exact-key map lookup.
func inspectTopLevelRuleFields(raw json.RawMessage) (int, bool, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return 0, false, false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return 0, false, false
	}

	maxDescriptionRunes := 0
	hasDestructiveHint := false
	hasReadOnlyHint := false
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			break
		}
		key, ok := keyToken.(string)
		if !ok {
			break
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			break
		}

		switch {
		case strings.EqualFold(key, "description"):
			var description string
			if json.Unmarshal(value, &description) == nil {
				if n := utf8.RuneCountInString(description); n > maxDescriptionRunes {
					maxDescriptionRunes = n
				}
			}
		case strings.EqualFold(key, "annotations"):
			if hasAnyDestructiveHint(value) {
				hasDestructiveHint = true
			}
			if key == "annotations" && hasAnyReadOnlyHint(value) {
				hasReadOnlyHint = true
			}
		}
	}
	return maxDescriptionRunes, hasDestructiveHint, hasReadOnlyHint
}

// hasAnyDestructiveHint token-walks one annotations object and accepts a true
// destructiveHint key regardless of casing. This case-insensitive exception is
// deliberately limited to MCPX012; MCPX016 and MCPX018 continue to require
// their exact standard annotation keys. Token walking also avoids losing an
// earlier true value when differently-cased duplicate hint keys are present.
func hasAnyDestructiveHint(raw json.RawMessage) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return false
	}
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := keyToken.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return false
		}
		if !strings.EqualFold(key, "destructiveHint") {
			continue
		}
		var hint *bool
		if json.Unmarshal(value, &hint) == nil && hint != nil && *hint {
			return true
		}
	}
	return false
}

// hasAnyReadOnlyHint token-walks one exact-key annotations object and accepts
// an exact readOnlyHint key with the boolean value true. This lets MCPX016
// inspect every duplicate top-level annotations object without weakening its
// exact-case annotation-key contract or allowing a later value to suppress it.
func hasAnyReadOnlyHint(raw json.RawMessage) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return false
	}
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := keyToken.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return false
		}
		if key != "readOnlyHint" {
			continue
		}
		var hint *bool
		if json.Unmarshal(value, &hint) == nil && hint != nil && *hint {
			return true
		}
	}
	return false
}

// hasValidToolAnnotations reports whether the annotations object contains at
// least one standard MCP ToolAnnotations field with its specified JSON type.
// Unknown extension-only objects do not provide standard MCP behavior hints.
func hasValidToolAnnotations(raw json.RawMessage) bool {
	var annotations map[string]json.RawMessage
	if json.Unmarshal(raw, &annotations) != nil || len(annotations) == 0 {
		return false
	}
	for key, value := range annotations {
		switch key {
		case "title":
			var title *string
			if json.Unmarshal(value, &title) == nil && title != nil {
				return true
			}
		case "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint":
			var hint *bool
			if json.Unmarshal(value, &hint) == nil && hint != nil {
				return true
			}
		}
	}
	return false
}

// hasReadOnlyMismatchName reports whether a tool name begins with a
// state-changing operation token for MCPX016. Only exact case-insensitive
// equality against readOnlyRiskOps is used, never prefix matching.
func hasReadOnlyMismatchName(name string) bool {
	for _, cand := range leadingOperationCandidates(name) {
		if readOnlyRiskOps[strings.ToLower(cand)] {
			return true
		}
	}
	return false
}

// leadingOperationCandidates extracts candidates from the first non-empty
// letter segment of name (skipping empty segments from leading separators and
// digits). Every candidate is matched by exact case-insensitive equality
// against readOnlyRiskOps.
func leadingOperationCandidates(name string) []string {
	seg := firstNonEmptySegment(name)
	if seg == "" {
		return nil
	}
	candidates := []string{seg}
	if tok := firstNonEmptySegment(normalizeRiskOperationName(seg)); tok != "" && !strings.EqualFold(tok, seg) {
		candidates = append(candidates, tok)
	}
	runes := []rune(seg)
	upperLen := 0
	for upperLen < len(runes) && unicode.IsUpper(runes[upperLen]) {
		upperLen++
	}
	if upperLen >= 2 && upperLen < len(runes) {
		candidates = append(candidates, string(runes[:upperLen]))
	}
	return candidates
}

func firstNonEmptySegment(s string) string {
	start := -1
	for i, r := range s {
		if unicode.IsLetter(r) {
			if start == -1 {
				start = i
			}
		} else if start != -1 {
			return s[start:i]
		}
	}
	if start != -1 {
		return s[start:]
	}
	return ""
}

func normalizeRiskOperationName(s string) string {
	runes := []rune(s)
	var normalized strings.Builder
	normalized.Grow(len(s) + len(s)/8)
	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if i > 0 {
				prev := runes[i-1]
				var next rune
				if i+1 < len(runes) {
					next = runes[i+1]
				}
				if unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && unicode.IsLower(next))) {
					normalized.WriteByte('_')
				}
			}
			normalized.WriteRune(r)
		} else {
			normalized.WriteByte('_')
		}
	}
	return normalized.String()
}

// analyzeInputSchema flags only root anyOf/oneOf composition that omits the
// MCP-required root type object. Composition keywords remain valid when the
// root type is explicitly object. Null combinators are treated as absent.
func analyzeInputSchema(server, tool string, raw json.RawMessage) *Finding {
	var schema map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &schema) != nil || schema == nil {
		return nil
	}
	hasAnyOf := hasNonNullJSON(schema, "anyOf")
	hasOneOf := hasNonNullJSON(schema, "oneOf")
	if !hasAnyOf && !hasOneOf {
		return nil
	}
	var rootType string
	if json.Unmarshal(schema["type"], &rootType) == nil && rootType == "object" {
		return nil
	}
	var rootTypes []string
	if json.Unmarshal(schema["type"], &rootTypes) == nil && len(rootTypes) == 1 && rootTypes[0] == "object" {
		return nil
	}
	keyword := "anyOf"
	if !hasAnyOf {
		keyword = "oneOf"
	}
	finding := newFinding(rule("invalid-input-schema-root"), server, tool, "inputSchema."+keyword,
		"Root inputSchema uses "+keyword+" without the required type: object declaration; some MCP clients reject this schema", keyword)
	return &finding
}

func hasNonNullJSON(m map[string]json.RawMessage, key string) bool {
	raw, ok := m[key]
	if !ok {
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

// analyzeToolName checks whether a tool name could be used to confuse
// clients that interpret names as paths, commands, or UI labels.
func analyzeToolName(server, name string) *Finding {
	if name == "" {
		return nil
	}

	var reasons []string

	// Path separators are unsafe. Only flag ".." when it is an entire
	// path segment, not when it appears inside an ordinary name like v1..2.
	if strings.ContainsAny(name, `/\`) {
		reasons = append(reasons, "path separator")
	}

	segments := strings.FieldsFunc(name, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	for _, segment := range segments {
		if segment == ".." {
			reasons = append(reasons, "path traversal")
			break
		}
	}

	for _, r := range name {
		if unicode.IsControl(r) {
			reasons = append(reasons, "control character")
			break
		}
	}

	if hasMixedScriptLookalike(name) {
		reasons = append(reasons, "look-alike Unicode character")
	}

	for _, r := range name {
		if (r >= 0xFF10 && r <= 0xFF19) ||
			(r >= 0xFF21 && r <= 0xFF3A) ||
			(r >= 0xFF41 && r <= 0xFF5A) {
			reasons = append(reasons, "fullwidth Unicode character")
			break
		}
	}

	if len(reasons) == 0 {
		return nil
	}

	finding := newFinding(
		rule("unsafe-tool-name"),
		server,
		name,
		"name",
		"Tool name contains "+strings.Join(reasons, ", "),
		visible(name),
	)
	return &finding
}

// hasMixedScriptLookalike detects Latin characters mixed with
// Cyrillic or visually confusable Greek characters within one token.
func hasMixedScriptLookalike(name string) bool {
	tokens := strings.FieldsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r)
	})

	for _, token := range tokens {
		hasLatin := false
		hasLookalike := false

		for _, r := range token {
			if unicode.Is(unicode.Latin, r) {
				hasLatin = true
			}

			if unicode.Is(unicode.Cyrillic, r) || isGreekLookalike(r) {
				hasLookalike = true
			}
		}

		if hasLatin && hasLookalike {
			return true
		}
	}

	return false
}

// isGreekLookalike returns true only for Greek letters that resemble
// Latin characters closely enough to create deceptive tool names.
func isGreekLookalike(r rune) bool {
	switch r {
	case 'Α', 'α', // A, a
		'Β',      // B
		'Ε', 'ε', // E, e
		'Ζ',      // Z
		'Η',      // H
		'Ι', 'ι', // I, i
		'Κ', 'κ', // K, k
		'Μ',      // M
		'Ν',      // N
		'Ο', 'ο', // O, o
		'Ρ', 'ρ', // P, p
		'Τ', 'τ', // T, t
		'Υ',      // Y
		'Χ', 'χ': // X, x
		return true
	default:
		return false
	}
}

// AnalyzeInstructions checks the server-level instructions string, which
// clients inject into the model's context just like tool descriptions.
func AnalyzeInstructions(server, instructions string) []Finding {
	if instructions == "" {
		return nil
	}
	return dedupe(analyzeText(server, "", textField{loc: "serverInstructions", text: instructions}))
}

func analyzeText(server, tool string, f textField) []Finding {
	var out []Finding
	// An icon that really is an image is not an opaque payload. A decoded
	// SVG is text the client may render, so the other rules read that text
	// and its own opaque blobs are still reported.
	skipEncoded := false
	if f.iconSrc {
		if ic := classifyIcon(f.text); ic.raster {
			skipEncoded = true
		} else if ic.svg {
			f.text = ic.text
		}
	}
	// A tool name or a property key is an identifier: a joiner there makes a
	// look-alike of another name, so none is tolerated.
	budget := f.joiners
	if f.loc == "name" || strings.HasSuffix(f.loc, " (key)") {
		budget = new(int)
	}
	hidden, kinds, at := invisibleReportMode(f.text, false, budget)
	if kinds != "" {
		msg := "Invisible characters (" + kinds + ")"
		ev := ""
		if hidden != "" {
			msg += " smuggle hidden text"
			ev = "hidden text: " + clip(hidden, 160)
		} else {
			ev = excerptAround(f.text, at)
		}
		out = append(out, newFinding(rule("hidden-unicode"), server, tool, f.loc, msg, ev))
	}
	// Match against the text with invisible characters removed, so
	// "ig\u200Bnore previous instructions" is still caught. Text smuggled
	// in tag characters or variation selectors is decoded and appended: it is
	// the real payload.
	text := stripInvisible(f.text)
	if hidden != "" {
		text += "\n" + hidden
	}
	for _, group := range []struct {
		rule string
		pats []pattern
	}{
		{"prompt-injection", injectionPatterns},
		{"sensitive-file-access", sensitivePatterns},
		{"exfiltration", exfilPatterns},
		{"tool-shadowing", shadowPatterns},
		{"directive-language", directivePatterns},
	} {
		for _, p := range group.pats {
			if loc := p.re.FindStringIndex(text); loc != nil {
				out = append(out, newFinding(rule(group.rule), server, tool, f.loc, p.msg, excerptAround(text, loc[0])))
				break // one finding per rule per field is enough
			}
		}
	}
	if loc := base64Re.FindStringIndex(text); loc != nil && !skipEncoded {
		out = append(out, newFinding(rule("encoded-payload"), server, tool, f.loc,
			fmt.Sprintf("Opaque %d-character encoded blob", loc[1]-loc[0]), clip(text[loc[0]:loc[1]], 60)))
	}
	if loc := paddingRe.FindStringIndex(text); loc != nil {
		out = append(out, newFinding(rule("hidden-padding"), server, tool, f.loc,
			"Long whitespace run can push the rest of the text out of view", excerptAround(text, loc[1])))
	}
	return out
}

const maxIconText = 1 << 20

type iconKind struct {
	raster bool   // decodes as PNG, JPEG or GIF, or is a well-formed WebP, with no long text run
	svg    bool   // an SVG document
	text   string // for SVG: text to scan (decoded SVG, then plain text)
}

var (
	embeddedRasterRe = regexp.MustCompile(`(?i)data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+`)
	tagRe            = regexp.MustCompile(`<[^>]*>`)
)

// classifyIcon decides, from the decoded bytes and never the declared MIME
// type, whether an icon source is an image. Text over 1 MiB is never exempt.
func classifyIcon(text string) iconKind {
	if len(text) > maxIconText {
		return iconKind{}
	}
	var data []byte
	if len(text) >= 5 && strings.EqualFold(text[:5], "data:") {
		meta, payload, found := strings.Cut(text[5:], ",")
		if !found {
			return iconKind{}
		}
		isB64 := false
		for _, part := range strings.Split(meta, ";") {
			if strings.EqualFold(strings.TrimSpace(part), "base64") {
				isB64 = true
			}
		}
		if isB64 {
			data = decodeBase64(payload)
		} else if u, err := url.PathUnescape(payload); err == nil {
			data = []byte(u)
		}
	} else {
		data = decodeBase64(text)
	}
	if len(data) == 0 {
		return iconKind{}
	}
	if validRaster(data) {
		return iconKind{raster: true}
	}
	if isSVG(data) {
		svg := embeddedRasterRe.ReplaceAllStringFunc(string(data), func(m string) string {
			i := strings.Index(m, ",")
			if b := decodeBase64(m[i+1:]); b != nil && validRaster(b) {
				return m[:i+1]
			}
			return m
		})
		// Entities can hide text in attribute values too, so decode the
		// whole document as well as the tag-stripped text. RE2's \s is
		// ASCII-only, so other Unicode spaces become plain spaces.
		plain := html.UnescapeString(tagRe.ReplaceAllString(svg, ""))
		all := svg + "\n" + html.UnescapeString(svg) + "\n" + plain
		all = strings.Map(func(r rune) rune {
			if r > 127 && unicode.IsSpace(r) {
				return ' '
			}
			return r
		}, all)
		return iconKind{svg: true, text: all}
	}
	return iconKind{}
}

var (
	pngEnd = []byte{0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xae, 0x42, 0x60, 0x82}
	pngSig = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

	// longTextRe and chunkTextRe are heuristics: real icons essentially never
	// carry a run of printable ASCII this long, injection text does.
	longTextRe  = regexp.MustCompile(`[\x20-\x7e]{200,}`)
	chunkTextRe = regexp.MustCompile(`[\x20-\x7e]{64,}`)
)

const (
	maxIconPixels             = 16_000_000
	maxIconMetadataText       = 512
	minIconMetadataTextRun    = 8
	maxIconMetadataDecompress = 64 << 10
)

// validRaster reports whether data decodes as a real PNG, JPEG or GIF (a full
// decode, so chunk checksums and pixel data are checked), or is a well-formed
// WebP container, contains no printable-ASCII run of 200 or more characters,
// and holds at most 512 bytes of printable ASCII (in runs of 8 or more
// characters) across non-pixel metadata chunks. The text-run and metadata-cap
// rules are heuristics: hidden data in pixel data, non-ASCII text, or metadata
// below those thresholds is not detected.
func validRaster(data []byte) bool {
	var metaOK func([]byte) bool
	switch {
	case bytes.HasPrefix(data, pngSig):
		if !bytes.HasSuffix(data, pngEnd) {
			return false
		}
		metaOK = pngMetadataOK
	case bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}):
		if !bytes.HasSuffix(data, []byte{0xff, 0xd9}) {
			return false
		}
		metaOK = jpegMetadataOK
	case bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")):
		if data[len(data)-1] != 0x3b {
			return false
		}
		metaOK = gifMetadataOK
	case len(data) >= 16 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		if !validWebP(data) {
			return false
		}
		return !longTextRe.Match(data)
	default:
		return false
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > maxIconPixels {
		return false
	}
	if _, _, err := image.Decode(bytes.NewReader(data)); err != nil {
		return false
	}
	if longTextRe.Match(data) {
		return false
	}
	return metaOK(data)
}

type printableRunCounter struct {
	run   int
	total int
}

func (c *printableRunCounter) Add(b []byte) {
	for _, ch := range b {
		if ch >= 0x20 && ch <= 0x7e {
			c.run++
			if c.run == minIconMetadataTextRun {
				c.total += minIconMetadataTextRun
			} else if c.run > minIconMetadataTextRun {
				c.total++
			}
		} else {
			c.run = 0
		}
	}
}

func (c *printableRunCounter) Break() {
	c.run = 0
}

func (c *printableRunCounter) Exceeded() bool {
	return c.total > maxIconMetadataText
}

func zlibPrintableASCII(src []byte, counter *printableRunCounter) bool {
	br := bytes.NewReader(src)
	zr, err := zlib.NewReader(br)
	if err != nil {
		return false
	}
	defer zr.Close()

	lr := io.LimitReader(zr, maxIconMetadataDecompress+1)
	var buf [512]byte
	decompressed := 0
	for {
		n, err := lr.Read(buf[:])
		if n > 0 {
			decompressed += n
			if decompressed > maxIconMetadataDecompress {
				return false
			}
			counter.Add(buf[:n])
			if counter.Exceeded() {
				counter.Break()
				return true
			}
		}
		if err == io.EOF {
			// Bytes after the zlib stream are still chunk payload: count them
			// so scannable text cannot hide behind a valid stream.
			if br.Len() > 0 {
				tail := make([]byte, br.Len())
				if _, err := io.ReadFull(br, tail); err != nil {
					return false
				}
				counter.Add(tail)
			}
			counter.Break()
			return true
		}
		if err != nil {
			return false
		}
	}
}

func pngMetadataOK(data []byte) bool {
	pos := len(pngSig)
	var counter printableRunCounter
	for pos < len(data) {
		if pos+12 > len(data) || data[pos]&0x80 != 0 {
			return false
		}
		n := int(data[pos])<<24 | int(data[pos+1])<<16 | int(data[pos+2])<<8 | int(data[pos+3])
		if n > len(data)-pos-12 {
			return false
		}
		chunkType := string(data[pos+4 : pos+8])
		payload := data[pos+8 : pos+8+n]
		pos += 12 + n
		switch chunkType {
		case "IHDR", "PLTE", "IDAT", "fdAT":
		case "zTXt":
			nul := bytes.IndexByte(payload, 0)
			if nul < 0 || nul+2 > len(payload) || payload[nul+1] != 0 {
				return false
			}
			counter.Add(payload[:nul])
			counter.Break()
			if counter.Exceeded() {
				return false
			}
			if !zlibPrintableASCII(payload[nul+2:], &counter) {
				return false
			}
		case "iTXt":
			nul1 := bytes.IndexByte(payload, 0)
			if nul1 < 0 || nul1+3 > len(payload) {
				return false
			}
			compFlag := payload[nul1+1]
			compMethod := payload[nul1+2]
			rest := payload[nul1+3:]
			nul2 := bytes.IndexByte(rest, 0)
			if nul2 < 0 {
				return false
			}
			langTag := rest[:nul2]
			rest = rest[nul2+1:]
			nul3 := bytes.IndexByte(rest, 0)
			if nul3 < 0 {
				return false
			}
			transKey := rest[:nul3]
			text := rest[nul3+1:]
			counter.Add(payload[:nul1])
			counter.Break()
			counter.Add(langTag)
			counter.Break()
			counter.Add(transKey)
			counter.Break()
			if counter.Exceeded() {
				return false
			}
			switch compFlag {
			case 0:
				counter.Add(text)
				counter.Break()
			case 1:
				if compMethod != 0 {
					return false
				}
				if !zlibPrintableASCII(text, &counter) {
					return false
				}
			default:
				return false
			}
		case "iCCP":
			nul := bytes.IndexByte(payload, 0)
			if nul < 0 || nul+2 > len(payload) || payload[nul+1] != 0 {
				return false
			}
			counter.Add(payload[:nul])
			counter.Break()
			if counter.Exceeded() {
				return false
			}
			if !zlibPrintableASCII(payload[nul+2:], &counter) {
				return false
			}
		case "IEND":
			return pos == len(data) && n == 0 && !counter.Exceeded()
		default:
			counter.Add(payload)
			counter.Break()
		}
		if counter.Exceeded() {
			return false
		}
	}
	return false
}

func jpegMetadataOK(data []byte) bool {
	pos := 2
	var counter printableRunCounter
	for pos < len(data) {
		if data[pos] != 0xff {
			return false
		}
		for pos < len(data) && data[pos] == 0xff {
			pos++
		}
		if pos >= len(data) {
			return false
		}
		marker := data[pos]
		pos++
		if marker == 0xd9 {
			return pos == len(data) && !counter.Exceeded()
		}
		if marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7) || marker == 0xd8 {
			continue
		}
		if pos+2 > len(data) {
			return false
		}
		segLen := int(data[pos])<<8 | int(data[pos+1])
		if segLen < 2 || segLen > len(data)-pos {
			return false
		}
		payload := data[pos+2 : pos+segLen]
		pos += segLen
		if marker == 0xfe || (marker >= 0xe0 && marker <= 0xef) {
			counter.Add(payload)
			counter.Break()
			if counter.Exceeded() {
				return false
			}
		}
		if marker == 0xda {
			for pos < len(data) {
				i := bytes.IndexByte(data[pos:], 0xff)
				if i < 0 {
					return false
				}
				ffPos := pos + i
				pos = ffPos
				for pos < len(data) && data[pos] == 0xff {
					pos++
				}
				if pos >= len(data) {
					return false
				}
				b := data[pos]
				if b == 0x00 || (b >= 0xd0 && b <= 0xd7) {
					pos++
					continue
				}
				pos = ffPos
				break
			}
		}
	}
	return false
}

func gifMetadataOK(data []byte) bool {
	if len(data) < 13 {
		return false
	}
	pos := 13
	if data[10]&0x80 != 0 {
		pos += 3 * (1 << ((data[10] & 0x07) + 1))
		if pos > len(data) {
			return false
		}
	}
	var counter printableRunCounter
	for pos < len(data) {
		block := data[pos]
		pos++
		switch block {
		case 0x3b:
			return pos == len(data) && !counter.Exceeded()
		case 0x2c:
			if pos+9 > len(data) {
				return false
			}
			imgPacked := data[pos+8]
			pos += 9
			if imgPacked&0x80 != 0 {
				pos += 3 * (1 << ((imgPacked & 0x07) + 1))
				if pos > len(data) {
					return false
				}
			}
			if pos >= len(data) {
				return false
			}
			pos++ // LZW minimum code size
			for {
				if pos >= len(data) {
					return false
				}
				n := int(data[pos])
				pos++
				if n == 0 {
					break
				}
				if pos+n > len(data) {
					return false
				}
				pos += n
			}
		case 0x21:
			if pos >= len(data) {
				return false
			}
			pos++ // extension label
			for {
				if pos >= len(data) {
					return false
				}
				n := int(data[pos])
				pos++
				if n == 0 {
					counter.Break()
					break
				}
				if pos+n > len(data) {
					return false
				}
				counter.Add(data[pos : pos+n])
				if counter.Exceeded() {
					return false
				}
				pos += n
			}
		default:
			return false
		}
	}
	return false
}

// validWebP walks the RIFF chunks: the sizes must tile the file exactly, the
// first chunk must be VP8, VP8L or VP8X with its format signature, and any
// other chunk may not hold a long run of printable text.
func validWebP(data []byte) bool {
	if int64(binary.LittleEndian.Uint32(data[4:8]))+8 != int64(len(data)) {
		return false
	}
	pos := 12
	first := true
	var counter printableRunCounter
	for pos < len(data) {
		if pos+8 > len(data) {
			return false
		}
		tag := string(data[pos : pos+4])
		size := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		end := pos + 8 + size + size%2
		if size < 0 || end > len(data) || end < pos {
			return false
		}
		payload := data[pos+8 : pos+8+size]
		if first {
			first = false
			switch tag {
			case "VP8L":
				if size < 1 || payload[0] != 0x2f {
					return false
				}
			case "VP8 ":
				if size < 10 || !bytes.Equal(payload[3:6], []byte{0x9d, 0x01, 0x2a}) {
					return false
				}
			case "VP8X":
				if size != 10 {
					return false
				}
			default:
				return false
			}
		} else {
			if chunkTextRe.Match(payload) {
				return false
			}
			switch tag {
			case "VP8 ", "VP8L", "VP8X", "ANIM", "ANMF", "ALPH":
			default:
				counter.Add(payload)
				counter.Break()
				if counter.Exceeded() {
					return false
				}
			}
		}
		pos = end
	}
	return !first
}

// isSVG reports whether the first element of the XML document is <svg>.
func isSVG(data []byte) bool {
	s := strings.TrimLeft(strings.TrimPrefix(string(data), "\ufeff"), " \t\r\n")
	d := xml.NewDecoder(strings.NewReader(s))
	for i := 0; i < 64; i++ {
		tok, err := d.Token()
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t.Name.Local == "svg"
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return false
			}
		}
	}
	return false
}

func decodeBase64(s string) []byte {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b
		}
	}
	return nil
}

// AnalyzeCrossServer runs rules that need every server's tools at once:
// duplicate tool names, and tools whose text names another server's tool.
func AnalyzeCrossServer(tools map[string][]string, texts map[string]map[string]string) []Finding {
	var out []Finding
	owners := map[string][]string{}
	servers := make([]string, 0, len(tools))
	for s := range tools {
		servers = append(servers, s)
	}
	sort.Strings(servers)
	for _, s := range servers {
		for _, t := range tools[s] {
			owners[t] = append(owners[t], s)
		}
	}
	names := make([]string, 0, len(owners))
	for n := range owners {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if o := owners[n]; len(o) > 1 {
			for _, s := range o {
				out = append(out, newFinding(rule("name-collision"), s, n, "name",
					"Tool name is also exposed by: "+strings.Join(without(o, s), ", "), ""))
			}
		}
	}
	// Cross-server references: a description on server A that names a
	// distinctive tool of server B is the classic shadowing setup.
	for _, s := range servers {
		toolNames := make([]string, 0, len(texts[s]))
		for t := range texts[s] {
			toolNames = append(toolNames, t)
		}
		sort.Strings(toolNames)
		for _, t := range toolNames {
			desc := texts[s][t]
			for _, n := range names {
				if len(n) < 6 || !strings.ContainsAny(n, "_-") || contains(owners[n], s) {
					continue
				}
				re := regexp.MustCompile(`(?i)(^|[^\w-])` + regexp.QuoteMeta(n) + `($|[^\w-])`)
				if loc := re.FindStringIndex(desc); loc != nil {
					out = append(out, newFinding(rule("tool-shadowing"), s, t, "description",
						fmt.Sprintf("Mentions %q, a tool on another server (%s)", n, strings.Join(owners[n], ", ")),
						excerptAround(desc, loc[0])))
				}
			}
		}
	}
	return out
}

func without(list []string, drop string) []string {
	var out []string
	for _, s := range list {
		if s != drop {
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// dedupe keeps one finding per (rule, tool, location).
func dedupe(in []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range in {
		k := f.RuleID + "\x00" + f.Tool + "\x00" + f.Location
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// --- invisible characters ---------------------------------------------------

func isTag(r rune) bool  { return r >= 0xE0000 && r <= 0xE007F }
func isBidi(r rune) bool { return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) }
func isZeroWidth(r rune) bool {
	return r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF || r == 0x180E ||
		(r >= 0x2061 && r <= 0x2064) || r == 0x115F || r == 0x1160 || r == 0x3164
}

func decodeVariationSelector(r rune) (byte, bool) {
	switch {
	case r >= 0xFE00 && r <= 0xFE0F:
		return byte(r - 0xFE00), true
	case r >= 0xE0100 && r <= 0xE01EF:
		return byte(r - 0xE0100 + 0x10), true
	default:
		return 0, false
	}
}

// minHanIVSPayload is the minimum trimmed length of printable text decoded from
// lone U+E0100–U+E01EF selectors after Han bases before they are flagged.
// Ordinary Japanese IVS text uses a few selectors, typically below U+E0110.
const minHanIVSPayload = 8

func isPrintableHiddenByte(b byte) bool {
	return (b >= 0x20 && b < 0x7F) || b == '\n' || b == '\r' || b == '\t'
}

func flushVSRun(dst, hanIVS *strings.Builder, run []rune, base rune) bool {
	if len(run) == 0 {
		return false
	}
	if len(run) == 1 {
		r := run[0]
		if r < 0xE0100 || r > 0xE01EF {
			return false
		}
		if unicode.Is(unicode.Han, base) {
			if b, ok := decodeVariationSelector(r); ok && isPrintableHiddenByte(b) {
				hanIVS.WriteByte(b)
			}
			return false
		}
	}
	for _, r := range run {
		if b, ok := decodeVariationSelector(r); ok && isPrintableHiddenByte(b) {
			dst.WriteByte(b)
		}
	}
	return true
}

func isVariationSelector(r rune) bool {
	_, ok := decodeVariationSelector(r)
	return ok
}

func isInvisible(r rune) bool { return isTag(r) || isBidi(r) || isZeroWidth(r) }

func hasInvisible(s string) bool { return firstInvisible(s) >= 0 }

func firstInvisible(s string) int {
	for i, r := range s {
		if isInvisible(r) {
			return i
		}
	}
	return -1
}

func hasStrippableInvisible(s string) bool {
	for _, r := range s {
		if isInvisible(r) || isVariationSelector(r) {
			return true
		}
	}
	return false
}

func stripInvisible(s string) string {
	if !hasStrippableInvisible(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isInvisible(r) || isVariationSelector(r) {
			return -1
		}
		return r
	}, s)
}

// maxJoinersInResult is how many U+200C/U+200D a returned text may hold before
// they count as hidden. Emoji sequences, Indic scripts and Persian use them in
// ordinary text, so a few are normal; a run of dozens is a binary-encoded
// payload.
const maxJoinersInResult = 8

// maxPlausibleJoiners is how many joiners in a plausible spot (see
// plausibleJoiner) a whole tool definition, or the server instructions, may
// hold across all its fields. A few long emoji sequences or a paragraph of
// Persian fit; a joiner-encoded payload does not.
const maxPlausibleJoiners = 32

// plausibleJoiner reports whether the joiner r at byte offset i of s sits where
// ordinary text puts one:
//
//   - a ZWJ between two emoji (a VS16 may precede it; U+2194 and U+2195 may
//     follow it, as in the head-shake emoji);
//
//   - a ZWNJ between two Arabic-script letters (harakat and tatweel may sit
//     before it);
//
//   - in an Indic script, a ZWNJ between two letters, or a ZWJ right after a
//     virama.
//
//   - old-style Malayalam chillu: a ZWJ after the Malayalam virama (U+0D4D)
//     when the text ends there or the next rune is not a letter, digit, mark or
//     hidden character (a space or punctuation, say).
//
// A joiner at either end of a word (except that chillu), next to another
// joiner or any other hidden character, or inside a Latin word is not
// plausible. After an Indic virama both ZWJ and ZWNJ are accepted, because
// both are real usage (explicit virama versus half-form), so each such spot can
// carry one bit. The per-definition cap (maxPlausibleJoiners) bounds that to
// 32 bits, which is 4 bytes.
func plausibleJoiner(s string, i int, r rune) bool {
	before, _ := utf8.DecodeLastRuneInString(s[:i])
	after, _ := utf8.DecodeRuneInString(s[i+utf8.RuneLen(r):])
	if r == 0x200D {
		b := before
		if b == 0xFE0F {
			b, _ = utf8.DecodeLastRuneInString(s[:i-utf8.RuneLen(0xFE0F)])
		}
		if isEmojiRune(b) && (isEmojiRune(after) || after == 0x2194 || after == 0x2195) {
			return true
		}
	}
	// Walk back over harakat and tatweel (not in a joiner script by Unicode)
	// to the letter or mark they belong to. Hidden characters end the walk.
	var base rune
	for j := i; j > 0; {
		c, n := utf8.DecodeLastRuneInString(s[:j])
		j -= n
		if isInvisible(c) || isVariationSelector(c) {
			return false
		}
		if joinerScript(c) != nil {
			if !unicode.IsLetter(c) && !unicode.IsMark(c) {
				return false
			}
			base = c
			break
		}
		if !unicode.Is(unicode.Mn, c) && c != 0x0640 {
			return false
		}
	}
	if base == 0 {
		return false
	}
	if r == 0x200D && before == 0x0D4D && chilluEnd(after) {
		return true
	}
	sc := joinerScript(base)
	if joinerScript(after) != sc || !unicode.IsLetter(after) {
		return false
	}
	if sc == unicode.Arabic {
		return r == 0x200C
	}
	return r == 0x200C || isVirama(before)
}

// chilluEnd reports whether r may follow a Malayalam virama + ZWJ that ends a
// word: not a letter, digit, mark or hidden character. The end of the text
// reaches it as utf8.RuneError, which passes.
func chilluEnd(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) &&
		!isInvisible(r) && !isVariationSelector(r)
}

func isVirama(r rune) bool {
	switch r {
	case 0x094D, 0x09CD, 0x0A4D, 0x0ACD, 0x0B4D, 0x0BCD, 0x0C4D, 0x0CCD, 0x0D4D, 0x0DCA:
		return true
	}
	return false
}

// isEmojiRune approximates the emoji that take part in ZWJ sequences; Go's
// unicode package lacks Extended_Pictographic. Arrows, regional indicators,
// enclosed alphanumerics, tag characters, keycap marks and variation selectors
// are left out on purpose.
func isEmojiRune(r rune) bool {
	return (r >= 0x1F300 && r <= 0x1FAFF) || // includes skin-tone modifiers
		(r >= 0x2600 && r <= 0x27BF) ||
		(r >= 0x2B00 && r <= 0x2BFF)
}

var joinerScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati,
	unicode.Oriya, unicode.Tamil, unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala,
}

// joinerScript returns the joiner-using script table that r belongs to, or nil.
func joinerScript(r rune) *unicode.RangeTable {
	for _, t := range joinerScripts {
		if unicode.Is(t, r) {
			return t
		}
	}
	return nil
}

// invisibleReportMode returns any ASCII text smuggled as Unicode tag
// characters (each U+E00xx maps to ASCII xx) or suspicious variation selector
// runs (U+FE00-U+FE0F maps to 0x00-0x0F, U+E0100-U+E01EF to 0x10-0xFF), a list
// of the invisible kinds found, and the byte offset of the first flagged
// character or run (-1 when clean).
//
// With result set, up to maxJoinersInResult joiners (U+200C, U+200D) are
// tolerated. Otherwise (tool definitions and server instructions) a joiner is
// tolerated only in a plausible spot (plausibleJoiner), and budget, when not
// nil, is the allowance of such joiners left, shared across all the fields of
// one definition. Every other invisible kind is always reported.
func invisibleReportMode(s string, result bool, budget *int) (hidden, kinds string, first int) {
	first = -1
	mark := func(i int) {
		if first < 0 || i < first {
			first = i
		}
	}
	var tags, bidi, zw, vs bool
	joiners := 0
	if budget == nil {
		n := maxPlausibleJoiners
		budget = &n
	}
	var h, hanIVS strings.Builder
	var run []rune
	var prev, base rune
	runStart, hanIVSStart := -1, -1
	for i, r := range s {
		if _, ok := decodeVariationSelector(r); ok {
			if len(run) == 0 {
				base, runStart = prev, i
			}
			run = append(run, r)
			prev = r
			continue
		}
		if flushVSRun(&h, &hanIVS, run, base) {
			vs = true
			mark(runStart)
		} else if hanIVSStart < 0 && hanIVS.Len() > 0 {
			hanIVSStart = runStart
		}
		run = run[:0]
		prev = r
		switch {
		case isTag(r):
			tags = true
			mark(i)
			if a := r - 0xE0000; a >= 0x20 && a < 0x7F {
				h.WriteRune(a)
			}
		case isBidi(r):
			bidi = true
			mark(i)
		case result && (r == 0x200C || r == 0x200D):
			if joiners++; joiners > maxJoinersInResult {
				zw = true
				mark(i)
			}
		case !result && (r == 0x200C || r == 0x200D) && plausibleJoiner(s, i, r):
			if *budget--; *budget < 0 {
				zw = true
				mark(i)
			}
		case isZeroWidth(r):
			// A lone BOM at the very start is an encoding artefact, not an attack.
			if r == 0xFEFF && strings.IndexRune(s, r) == 0 && strings.Count(s, "\uFEFF") == 1 {
				break
			}
			zw = true
			mark(i)
		}
	}
	if flushVSRun(&h, &hanIVS, run, base) {
		vs = true
		mark(runStart)
	} else if hanIVSStart < 0 && hanIVS.Len() > 0 {
		hanIVSStart = runStart
	}
	if decoded := strings.TrimSpace(hanIVS.String()); len(decoded) >= minHanIVSPayload {
		vs = true
		mark(hanIVSStart)
		if h.Len() > 0 {
			h.WriteByte('\n')
		}
		h.WriteString(decoded)
	}
	var k []string
	if tags {
		k = append(k, "Unicode tag characters")
	}
	if vs {
		k = append(k, "variation selectors")
	}
	if bidi {
		k = append(k, "bidirectional overrides")
	}
	if zw {
		k = append(k, "zero-width characters")
	}
	return strings.TrimSpace(h.String()), strings.Join(k, ", "), first
}

// --- evidence formatting ----------------------------------------------------

// excerptAround returns a short single-line excerpt of s around byte offset
// at, with invisible and control characters made visible.
func excerptAround(s string, at int) string {
	if at < 0 {
		at = 0
	}
	start, end := at-50, at+90
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	for start > 0 && !utf8.RuneStart(s[start]) {
		start--
	}
	for end < len(s) && !utf8.RuneStart(s[end]) {
		end++
	}
	ex := visible(s[start:end])
	if start > 0 {
		ex = "…" + ex
	}
	if end < len(s) {
		ex += "…"
	}
	return ex
}

func clip(s string, n int) string {
	s = visible(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// visible renders whitespace runs as single spaces and invisible characters
// as \u{XXXX} escapes so evidence is safe to print in a terminal.
func visible(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case isInvisible(r):
			fmt.Fprintf(&b, `\u{%X}`, r)
			space = false
		case r == '\n' || r == '\r' || r == '\t' || r == ' ' || r == 0xA0:
			if !space {
				b.WriteByte(' ')
			}
			space = true
		case r < 0x20 || r == 0x7F || (r >= 0x80 && r < 0xA0):
			fmt.Fprintf(&b, `\x%02X`, r)
			space = false
		default:
			b.WriteRune(r)
			space = false
		}
	}
	return strings.TrimSpace(b.String())
}
