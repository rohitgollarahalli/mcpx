package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/rohitgollarahalli/mcpx/internal/dlp"
)

type agentSettingsTarget struct {
	path     string
	realPath string
	skipped  string
	client   string
	scope    string
}

type claudePermissions struct {
	DefaultMode string   `json:"defaultMode"`
	Allow       []string `json:"allow"`
}

type claudeHook struct {
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

type claudeHookGroup struct {
	Hooks []claudeHook `json:"hooks"`
}

var defaultManagedSettingsPath = platformManagedSettingsPath

func platformManagedSettingsPath() string {
	switch runtime.GOOS {
	case "windows":
		if programFiles := os.Getenv("ProgramFiles"); programFiles != "" {
			return filepath.Join(programFiles, "ClaudeCode", "managed-settings.json")
		}
	case "darwin":
		return filepath.Join(
			string(filepath.Separator),
			"Library",
			"Application Support",
			"ClaudeCode",
			"managed-settings.json",
		)
	default:
		return filepath.Join(
			string(filepath.Separator),
			"etc",
			"claude-code",
			"managed-settings.json",
		)
	}

	return ""
}

func discoverAgentSettings(workDir, homeDir string, managedPathOverride ...string) []agentSettingsTarget {
	var targets []agentSettingsTarget
	seen := make(map[string]bool)

	add := func(client, scope, path, boundary string) {
		real, skipped, ok := resolveAgentFile(path, boundary)
		if !ok {
			return
		}

		key := real
		if resolved, err := filepath.Abs(real); err == nil {
			key = filepath.Clean(resolved)
		}
		if seen[key] {
			return
		}
		seen[key] = true

		targets = append(targets, agentSettingsTarget{
			path:     path,
			realPath: real,
			skipped:  skipped,
			client:   client,
			scope:    scope,
		})
	}

	if homeDir != "" {
		if abs, err := filepath.Abs(homeDir); err == nil {
			homeDir = abs
		}
		if real, err := filepath.EvalSymlinks(homeDir); err == nil {
			homeDir = real
		}
	}

	if workDir != "" {
		if abs, err := filepath.Abs(workDir); err == nil {
			workDir = abs
		}
		if real, err := filepath.EvalSymlinks(workDir); err == nil {
			workDir = real
		}

		dirs, root := agentDirs(workDir)
		boundary := root
		if real, err := filepath.EvalSymlinks(root); err == nil {
			boundary = real
		}

		for _, dir := range dirs {
			sameAsHome := filepath.Clean(dir) == filepath.Clean(homeDir)
			if runtime.GOOS == "windows" {
				sameAsHome = strings.EqualFold(filepath.Clean(dir), filepath.Clean(homeDir))
			}
			if sameAsHome {
				continue
			}
			add(
				"Claude Code",
				"project",
				filepath.Join(dir, ".claude", "settings.json"),
				boundary,
			)
			add(
				"Claude Code",
				"project",
				filepath.Join(dir, ".claude", "settings.local.json"),
				boundary,
			)
		}
	}

	if homeDir != "" {
		add(
			"Claude Code",
			"user",
			filepath.Join(homeDir, ".claude", "settings.json"),
			"",
		)
		add(
			"Codex",
			"user",
			filepath.Join(homeDir, ".codex", "config.toml"),
			"",
		)
	}

	var managedPath string
	if len(managedPathOverride) > 0 && managedPathOverride[0] != "" {
		managedPath = managedPathOverride[0]
	} else {
		managedPath = defaultManagedSettingsPath()
	}

	if managedPath != "" {
		add("Claude Code", "managed", managedPath, "")
	}

	return targets
}

func auditAgentSettings(workDir, homeDir string, managedPathOverride ...string) ([]AgentSettingsFile, []Finding) {
	return auditAgentSettingsWithReader(workDir, homeDir, readCapped, managedPathOverride...)
}

func auditAgentSettingsWithReader(
	workDir, homeDir string,
	readFile func(string) ([]byte, error),
	managedPathOverride ...string,
) ([]AgentSettingsFile, []Finding) {
	var files []AgentSettingsFile
	var findings []Finding

	for _, target := range discoverAgentSettings(workDir, homeDir, managedPathOverride...) {
		entry := AgentSettingsFile{
			Path:   target.path,
			Client: target.client,
		}

		if target.skipped != "" {
			entry.Error = target.skipped
			files = append(files, entry)
			continue
		}

		data, err := readFile(target.realPath)
		if err != nil {
			entry.Error = err.Error()
			files = append(files, entry)
			continue
		}

		switch target.client {
		case "Claude Code":
			var settings map[string]json.RawMessage
			jsonData := strings.TrimPrefix(string(data), "\uFEFF")

			if strings.TrimSpace(jsonData) == "" {
				settings = make(map[string]json.RawMessage)
			} else if err := json.Unmarshal([]byte(jsonData), &settings); err != nil {
				entry.Error = err.Error()
				break
			}

			if settings == nil {
				entry.Error = "settings must contain a JSON object"
				break
			}

			settings, err = validateClaudeSettings(settings)
			if err != nil {
				entry.Error = err.Error()
			}

			findings = append(findings, auditClaudeSettings(target, settings)...)

		case "Codex":
			// Decode into a generic map because approval_policy can be
			// either a string or a TOML table in valid configurations.
			var config map[string]any

			if _, err := toml.Decode(string(data), &config); err != nil {
				entry.Error = err.Error()
				break
			}

			approvalPolicy, approvalIsString :=
				config["approval_policy"].(string)
			sandboxMode, sandboxIsString :=
				config["sandbox_mode"].(string)

			if approvalIsString &&
				sandboxIsString &&
				approvalPolicy == "never" &&
				sandboxMode == "danger-full-access" {
				findings = append(findings, settingsFinding(
					"codex-full-access",
					target,
					"approval_policy + sandbox_mode",
					"Codex disables approvals while allowing unrestricted filesystem and network access. Use a restrictive approval policy and sandbox mode.",
					fmt.Sprintf("approval_policy=%q, sandbox_mode=%q", approvalPolicy, sandboxMode),
				))
			}
		}

		files = append(files, entry)
	}

	return files, findings
}

func validateClaudeSettings(settings map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	validated := make(map[string]json.RawMessage, len(settings))
	for key, value := range settings {
		validated[key] = value
	}

	var validationErrors []error

	// Validate permission keys independently so one malformed value
	// cannot hide findings in another valid value.
	if raw := settings["permissions"]; len(raw) > 0 {
		var permissions map[string]json.RawMessage
		if err := json.Unmarshal(raw, &permissions); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("invalid permissions settings: %w", err))
			delete(validated, "permissions")
		} else {
			for key, value := range permissions {
				switch key {
				case "defaultMode":
					var mode string
					if err := json.Unmarshal(value, &mode); err != nil {
						validationErrors = append(validationErrors, fmt.Errorf("invalid permissions.defaultMode setting: %w", err))
						delete(permissions, key)
					}
				case "allow":
					var entries []json.RawMessage
					if err := json.Unmarshal(value, &entries); err != nil {
						validationErrors = append(validationErrors, fmt.Errorf("invalid permissions.allow setting: %w", err))
						delete(permissions, key)
						continue
					}

					var allow []string
					for i, entry := range entries {
						var rule string
						if err := json.Unmarshal(entry, &rule); err != nil {
							validationErrors = append(validationErrors,
								fmt.Errorf("invalid permissions.allow[%d] setting: %w", i, err))
							continue
						}
						allow = append(allow, rule)
					}

					encoded, err := json.Marshal(allow)
					if err != nil {
						validationErrors = append(validationErrors, fmt.Errorf("could not encode permissions.allow setting: %w", err))
						delete(permissions, key)
					} else {
						permissions[key] = encoded
					}
				}
			}

			if encoded, err := json.Marshal(permissions); err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("could not encode permissions settings: %w", err))
				delete(validated, "permissions")
			} else {
				validated["permissions"] = encoded
			}
		}
	}

	// Validate hook events independently so one malformed event cannot
	// hide valid hooks in other events.
	if raw := settings["hooks"]; len(raw) > 0 {
		var hooks map[string]json.RawMessage
		if err := json.Unmarshal(raw, &hooks); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("invalid hooks settings: %w", err))
			delete(validated, "hooks")
		} else {
			for event, value := range hooks {
				var groups []claudeHookGroup
				if err := json.Unmarshal(value, &groups); err != nil {
					validationErrors = append(validationErrors, fmt.Errorf("invalid hooks.%s settings: %w", event, err))
					delete(hooks, event)
				}
			}

			if encoded, err := json.Marshal(hooks); err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("could not encode hooks settings: %w", err))
				delete(validated, "hooks")
			} else {
				validated["hooks"] = encoded
			}
		}
	}

	return validated, errors.Join(validationErrors...)
}

func auditClaudeSettings(
	target agentSettingsTarget,
	settings map[string]json.RawMessage,
) []Finding {
	var findings []Finding

	var permissions claudePermissions
	if raw := settings["permissions"]; len(raw) > 0 {
		_ = json.Unmarshal(raw, &permissions)

		if target.scope != "project" &&
			permissions.DefaultMode == "bypassPermissions" {
			findings = append(findings, settingsFinding(
				"approval-bypass",
				target,
				"permissions.defaultMode",
				"Claude Code is configured to bypass permission prompts. Use a permission mode that requires approval for risky actions.",
				fmt.Sprintf("permissions.defaultMode=%q", permissions.DefaultMode),
			))
		}

		for _, rule := range permissions.Allow {
			normalized := strings.Join(strings.Fields(rule), "")
			if strings.EqualFold(normalized, "Bash") ||
				strings.EqualFold(normalized, "*") ||
				strings.EqualFold(normalized, "Bash(*)") ||
				strings.EqualFold(normalized, "Bash(*:*)") ||
				strings.EqualFold(normalized, "Bash(**)") {
				findings = append(findings, settingsFinding(
					"unrestricted-bash",
					target,
					"permissions.allow",
					"Claude Code allows unrestricted Bash commands. Remove the broad Bash allow rule and allow only specific commands.",
					fmt.Sprintf("permissions.allow=%q", rule),
				))
				break
			}
		}
	}

	if target.scope == "project" {
		var hooks map[string][]claudeHookGroup
		if raw := settings["hooks"]; len(raw) > 0 {
			_ = json.Unmarshal(raw, &hooks)
		}

		for event, groups := range hooks {
			for groupIndex, group := range groups {
				for hookIndex, hook := range group.Hooks {
					hookType := strings.ToLower(strings.TrimSpace(hook.Type))
					command := strings.TrimSpace(hook.Command)

					if len(hook.Args) > 0 {
						command += " " + strings.Join(hook.Args, " ")
					}

					severity := SevInfo
					message := fmt.Sprintf(
						"Project-level Claude Code hook of type %q is configured.",
						hookType,
					)

					if hookType == "command" {
						message = "Project-level Claude Code hook runs a command."
						if riskyHookCommand(command) {
							severity = SevHigh
							message = "Project-level Claude Code hook appears to download and execute code."
						}
					}

					location := fmt.Sprintf(
						"hooks.%s[%d].hooks[%d]",
						event,
						groupIndex,
						hookIndex,
					)

					if hookType == "command" {
						location += ".command"
					} else {
						location += ".type"
					}

					finding := settingsFinding(
						"project-hook",
						target,
						location,
						message+" Review the hook configuration before trusting this project.",
						sanitizeHookEvidence(hook.Type, command),
					)
					finding.Severity = severity
					findings = append(findings, finding)
				}
			}
		}
	}

	return findings
}

var (
	bearerTokenPattern = regexp.MustCompile(`(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+`)
	secretFlagPattern  = regexp.MustCompile(`(?i)(--(?:token|api[-_]?key|secret|password)(?:=|\s+))(?:"[^"]*"|'[^']*'|[^\s;&|]+)`)

	curlUserPattern        = regexp.MustCompile(`(^|\s)(-u|--user)(=|\s+)(?:"[^"]*"|'[^']*'|[^\s;&|]+)`)
	curlCompactUserPattern = regexp.MustCompile(`(^|\s)-u([^\s;&|]+)`)

	urlUserInfoPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^ \t\r\n?#;|&'"]*@)`)

	hookTokenPattern = regexp.MustCompile(`\b(?:sk-ant-[A-Za-z0-9_-]+|sk-proj-[A-Za-z0-9_-]+|xoxb-[A-Za-z0-9-]+)\b`)
)

var hookEvidenceScanner = func() *dlp.Scanner {
	scanner, err := dlp.New(nil, nil)
	if err != nil {
		return nil
	}
	return scanner
}()

func sanitizeHookEvidence(hookType, command string) string {
	// Handle quoted headers and key/value pairs first. Prose mode preserves
	// closing quotes and the remainder of the shell command.
	command = redactPairs(command, true)

	// Handle URL userinfo, including passwords containing '/' or '@'.
	command = urlUserInfoPattern.ReplaceAllStringFunc(command, func(value string) string {
		schemeEnd := strings.Index(value, "://")
		if schemeEnd < 0 {
			return value
		}

		prefix := value[:schemeEnd+3]
		userInfo := value[schemeEnd+3 : len(value)-1]
		colon := strings.IndexByte(userInfo, ':')
		if colon < 0 {
			return prefix + "[REDACTED]@"
		}
		return prefix + userInfo[:colon+1] + "[REDACTED]@"
	})

	// The general URL redactor handles query values and URL fragments.
	command = urlInText.ReplaceAllStringFunc(command, redactURL)

	// Only interpret -u as credentials when the command itself is curl.
	// This avoids masking pip -U and sudo -u.
	fields := strings.Fields(command)
	isCurl := len(fields) > 0 && strings.EqualFold(commandName(fields[0]), "curl")
	if isCurl {
		command = curlCompactUserPattern.ReplaceAllString(command, "${1}-u[REDACTED]")
		command = curlUserPattern.ReplaceAllString(command, "${1}${2}${3}[REDACTED]")
	}

	command = secretFlagPattern.ReplaceAllString(command, "${1}[REDACTED]")
	command = bearerTokenPattern.ReplaceAllString(command, "${1}[REDACTED]")
	command = hookTokenPattern.ReplaceAllString(command, "[REDACTED]")

	// Reuse the established provider token patterns (GitHub, GitLab, AWS, JWT).
	if hookEvidenceScanner != nil {
		command, _ = hookEvidenceScanner.Redact(command)
	}

	const maxEvidenceRunes = 512
	runes := []rune(command)
	if len(runes) > maxEvidenceRunes {
		command = string(runes[:maxEvidenceRunes]) + "…"
	}

	return fmt.Sprintf("type=%q, command=%q", hookType, command)
}

func riskyHookCommand(command string) bool {
	lower := strings.ToLower(command)

	// Detect command substitution inside quoted shell arguments.
	if strings.Contains(lower, "$(") &&
		containsAny(lower,
			"eval ",
			"sh -c",
			"bash -c",
			"zsh -c",
		) &&
		containsAny(lower,
			"curl ",
			"wget ",
			"iwr ",
			"irm ",
		) {
		return true
	}

	tokens := tokenizeCommand(command)

	isFetcher := func(token string) bool {
		switch commandName(token) {
		case "curl", "wget", "iwr", "irm", "invoke-webrequest",
			"invoke-restmethod", "downloadstring", "downloadfile":
			return true
		default:
			return false
		}
	}

	isInterpreter := func(token string) bool {
		switch commandName(token) {
		case "sh", "bash", "zsh", "dash",
			"python", "python2", "python3",
			"node", "perl", "ruby", "php",
			"iex", "invoke-expression",
			"powershell", "pwsh":
			return true
		default:
			return false
		}
	}

	isDataParser := func(name, script string) bool {
		script = strings.ToLower(script)

		switch name {
		case "python", "python2", "python3":
			return (strings.Contains(script, "json.load(sys.stdin)") ||
				strings.Contains(script, "json.loads(sys.stdin.read())")) &&
				!containsAny(script, "eval(", "exec(", "__import__")

		case "node":
			return strings.Contains(script, "process.stdin") &&
				!containsAny(script,
					"eval(", "function(", "child_process",
					"exec(", "spawn(", "require(",
				)

		case "ruby":
			return strings.Contains(script, "json.parse(stdin.read)") &&
				!containsAny(script, "eval(", "system(", "exec(", "`")
		}

		return false
	}

	// Detect downloads piped directly or indirectly into an interpreter.
	for i, token := range tokens {
		if token != "|" && token != "|&" {
			continue
		}

		pipelineStart := i - 1
		for pipelineStart >= 0 &&
			tokens[pipelineStart] != ";" &&
			tokens[pipelineStart] != "&&" &&
			tokens[pipelineStart] != "||" {
			pipelineStart--
		}

		hasFetcher := false
		for j := pipelineStart + 1; j < i; j++ {
			if isFetcher(tokens[j]) {
				hasFetcher = true
				break
			}
		}
		if !hasFetcher {
			continue
		}

		start := i + 1

		if start < len(tokens) && tokens[start] == "&" {
			start++
		}

		// Handle parenthesized pipeline commands.
		if start < len(tokens) && tokens[start] == "(" {
			start++
		}

		for start < len(tokens) &&
			(commandName(tokens[start]) == "tee" ||
				commandName(tokens[start]) == "xargs") {
			if commandName(tokens[start]) == "tee" {
				for start < len(tokens) && tokens[start] != "|" && tokens[start] != "|&" {
					start++
				}
				if start < len(tokens) {
					start++
					if start < len(tokens) && tokens[start] == "&" {
						start++
					}
				}
			} else {
				start++
			}
		}

		if start < len(tokens) && commandName(tokens[start]) == "sudo" {
			start++
			for start < len(tokens) && strings.HasPrefix(tokens[start], "-") {
				option := tokens[start]
				start++

				if strings.Contains(option, "=") {
					continue
				}

				switch option {
				case "-u", "-g", "-h", "-p",
					"--user", "--group", "--host", "--prompt":
					start++
				}
			}
		}

		for start < len(tokens) {
			name := commandName(tokens[start])
			if name == "env" || name == "command" ||
				name == "exec" || name == "nohup" {
				start++
				continue
			}

			// Skip environment assignments passed to env.
			if strings.Contains(tokens[start], "=") &&
				!strings.HasPrefix(tokens[start], "-") {
				start++
				continue
			}

			break
		}

		if start < len(tokens) && isInterpreter(tokens[start]) {
			name := commandName(tokens[start])

			// Reading downloaded data with a narrowly recognized parser is
			// not execution of the downloaded content.
			if start+2 < len(tokens) {
				option := tokens[start+1]
				if (name == "python" || name == "python2" ||
					name == "python3") && option == "-c" &&
					isDataParser(name, tokens[start+2]) {
					continue
				}

				if (name == "node" || name == "ruby") &&
					(option == "-e" || option == "-pe" || option == "-ne") &&
					isDataParser(name, tokens[start+2]) {
					continue
				}
			}

			// Parsing downloaded data with a script is not execution
			// of the downloaded content.
			if (name == "python" || name == "python2" || name == "python3" ||
				name == "node") &&
				start+1 < len(tokens) &&
				!strings.HasPrefix(tokens[start+1], "-") {
				continue
			}

			// JSON formatting is not execution of downloaded code.
			if name == "python" || name == "python2" || name == "python3" {
				if start+1 < len(tokens) && tokens[start+1] == "-mjson.tool" {
					continue
				}
				if start+2 < len(tokens) &&
					tokens[start+1] == "-m" &&
					tokens[start+2] == "json.tool" {
					continue
				}
			}

			return true
		}
	}

	// Detect process substitution: bash <(curl ...) or similar.
	for i, token := range tokens {
		if token == "<" && i+1 < len(tokens) && tokens[i+1] == "(" {
			for j := i + 2; j < len(tokens) && tokens[j] != ")"; j++ {
				if isFetcher(tokens[j]) {
					return true
				}
			}
		}
	}

	// Detect command substitution used by an execution command.
	for i, token := range tokens {
		if token != "$" || i+1 >= len(tokens) || tokens[i+1] != "(" {
			continue
		}

		hasFetcher := false
		for j := i + 2; j < len(tokens) && tokens[j] != ")"; j++ {
			if isFetcher(tokens[j]) {
				hasFetcher = true
				break
			}
		}
		if !hasFetcher {
			continue
		}

		for _, candidate := range tokens {
			switch commandName(candidate) {
			case "eval", "sh", "bash", "zsh", "dash",
				"powershell", "pwsh", "iex", "invoke-expression":
				return true
			}
		}
	}

	// Detect downloading a file and executing that same file later.
	for i, token := range tokens {
		if !isFetcher(token) {
			continue
		}

		var outputFile string
		for j := i + 1; j+1 < len(tokens); j++ {
			if tokens[j] == "-o" || tokens[j] == "-O" ||
				tokens[j] == "--output" ||
				tokens[j] == ">" || tokens[j] == ">>" {
				outputFile = tokens[j+1]
				break
			}
		}

		if outputFile == "" && commandName(token) == "wget" {
			for j := i + 1; j < len(tokens); j++ {
				if strings.HasPrefix(tokens[j], "http://") ||
					strings.HasPrefix(tokens[j], "https://") {
					urlPath := strings.SplitN(tokens[j], "?", 2)[0]
					urlPath = strings.SplitN(urlPath, "#", 2)[0]
					candidate := filepath.Base(strings.TrimRight(urlPath, "/"))
					if candidate != "." && candidate != "/" {
						outputFile = candidate
					}
					break
				}
			}
		}

		if outputFile == "" {
			continue
		}

		for j := i + 1; j+1 < len(tokens); j++ {
			if tokens[j] != "&&" && tokens[j] != ";" {
				continue
			}

			if isInterpreter(tokens[j+1]) {
				for k := j + 2; k < len(tokens); k++ {
					if filepath.Clean(tokens[k]) == filepath.Clean(outputFile) {
						return true
					}
				}
				continue
			}

			if filepath.Clean(tokens[j+1]) == filepath.Clean(outputFile) {
				return true
			}

			for k := j + 2; k < len(tokens); k++ {
				if filepath.Clean(tokens[k]) == filepath.Clean(outputFile) {
					return true
				}
			}
		}
	}

	// Detect PowerShell WebClient DownloadString execution.
	if strings.Contains(lower, "iex") &&
		strings.Contains(lower, "new-object") &&
		strings.Contains(lower, "net.webclient") &&
		strings.Contains(lower, ".downloadstring(") {
		return true
	}

	// Detect bare PowerShell iex (iwr ...) and iex (irm ...).
	for i, token := range tokens {
		switch commandName(token) {
		case "iex", "invoke-expression":
			for j := i + 1; j+1 < len(tokens) && tokens[j] != ")"; j++ {
				if tokens[j] == "(" && isFetcher(tokens[j+1]) {
					return true
				}
			}
		}
	}

	// Detect PowerShell command expressions that download and execute code.
	if containsAny(lower, "powershell ", "pwsh ") &&
		containsAny(lower, "-c ", "-command ") &&
		containsAny(lower, "iex", "invoke-expression") &&
		containsAny(lower,
			"iwr ",
			"irm ",
			"invoke-webrequest",
			"invoke-restmethod",
		) {
		return true
	}

	return false
}

func commandName(token string) string {
	token = strings.TrimSpace(token)
	token = strings.Trim(token, `"'`)
	token = strings.TrimRight(token, ",;)")
	token = strings.ReplaceAll(token, `\`, "/")

	if index := strings.LastIndex(token, "/"); index >= 0 {
		token = token[index+1:]
	}

	return strings.ToLower(token)
}

func tokenizeCommand(command string) []string {
	var tokens []string
	var current strings.Builder
	var quote rune
	var parenDepth int

	flush := func() {
		if current.Len() > 0 {
			tokens = append(tokens, current.String())
			current.Reset()
		}
	}

	runes := []rune(command)

	for i := 0; i < len(runes); i++ {
		r := runes[i]

		if quote != 0 {
			if r == '\\' && i+1 < len(runes) {
				i++
				current.WriteRune(runes[i])
				continue
			}
			if r == quote {
				quote = 0
				continue
			}
			current.WriteRune(r)
			continue
		}

		switch r {
		case '\'', '"', '`':
			quote = r
		case '(':
			flush()
			parenDepth++
			tokens = append(tokens, "(")
		case ')':
			flush()
			if parenDepth > 0 {
				parenDepth--
			}
			tokens = append(tokens, ")")
		case ' ', '\t', '\n', '\r':
			flush()
		case '|', ';', '&', '<', '>':
			flush()
			operator := string(r)
			if i+1 < len(runes) && runes[i+1] == r {
				operator += operator
				i++
			}
			tokens = append(tokens, operator)
		case '#':
			if current.Len() == 0 {
				for i+1 < len(runes) && runes[i+1] != '\n' {
					i++
				}
			} else {
				current.WriteRune(r)
			}
		default:
			current.WriteRune(r)
		}
	}

	flush()
	return tokens
}

func containsAny(value string, patterns ...string) bool {
	for _, pattern := range patterns {
		if strings.Contains(value, pattern) {
			return true
		}
	}
	return false
}

func settingsFinding(
	name string,
	target agentSettingsTarget,
	location string,
	message string,
	evidence string,
) Finding {
	f := newFinding(
		rule(name),
		target.client+" settings",
		"",
		location,
		message,
		evidence,
	)
	f.Source = target.path
	return f
}
