package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// writeFakeMcpx puts an `mcpx` on PATH that responds to `scan --help`, records
// its scan arguments, prints a SARIF stub (unless silent), writes a Markdown
// stub when mdFile is set, and exits with code.
func writeFakeMcpx(t *testing.T, code int, silent bool, mdFile string, supportsMarkdown bool) (binDir, argsFile string) {
	t.Helper()
	binDir = t.TempDir()
	argsFile = filepath.Join(binDir, "args")
	helpLine := "  -format string\n"
	if supportsMarkdown {
		helpLine += "  -markdown-out string\n"
	}
	body := "#!/bin/sh\n" +
		"if [ \"${1:-}\" = \"scan\" ] && [ \"${2:-}\" = \"--help\" ]; then\n" +
		"  printf '%s' '" + helpLine + "' >&2\n" +
		"  exit 0\n" +
		"fi\n" +
		"printf '%s\\n' \"$@\" > '" + argsFile + "'\n"
	if !silent {
		body += "echo '{\"version\":\"2.1.0\"}'\n"
	}
	if mdFile != "" {
		body += "echo '## mcpx scan' > '" + mdFile + "'\n"
	}
	body += "exit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(filepath.Join(binDir, "mcpx"), []byte(body), 0o700); err != nil { //nolint:gosec // test stub must be executable
		t.Fatal(err)
	}
	return binDir, argsFile
}

func requireSh(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is required for POSIX action script tests")
	}
	return sh
}

// normalizeActionArgs makes path comparisons independent of the separator
// used by the POSIX shell on the current platform.
func normalizeActionArgs(args string) string {
	if runtime.GOOS != "windows" {
		return args
	}
	return strings.ReplaceAll(args, `\`, `/`)
}

func TestActionScanScript(t *testing.T) {
	sh := requireSh(t)
	cases := []struct {
		name      string
		code      int
		silent    bool
		paths     string
		baseline  string
		failOn    string
		wantSarif string
		wantArgs  string
	}{
		{"clean", 0, false, ".mcp.json  a.json", "", "", "true", "scan|--format|sarif|--fail-on|high|--|.mcp.json|a.json"},
		{"findings", 1, false, "x.json", "", "medium", "true", "scan|--format|sarif|--fail-on|medium|--|x.json"},
		{"error", 2, true, "x.json", "", "none", "false", "scan|--format|sarif|--fail-on|none|--|x.json"},
		{"baseline", 0, false, "x.json", "bl.json", "high", "true", "scan|--format|sarif|--fail-on|high|--baseline|bl.json|--|x.json"},
		{"no paths means discover", 0, false, "", "", "high", "true", "scan|--format|sarif|--fail-on|high"},
		{"dash path is not a flag", 0, false, "--fail-on=none", "", "high", "true", "scan|--format|sarif|--fail-on|high|--|--fail-on=none"},
		{"glob chars are not expanded", 0, false, "*.json", "", "high", "true", "scan|--format|sarif|--fail-on|high|--|*.json"},
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "action-scan.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin, argsFile := writeFakeMcpx(t, tc.code, tc.silent, "", false)
			dir := t.TempDir()
			out := filepath.Join(dir, "out")
			cmd := exec.Command(sh, script) //nolint:gosec // fixed repo script
			cmd.Dir = dir
			_ = os.WriteFile(filepath.Join(dir, "a.json"), nil, 0o600) // the glob test must not expand to this
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"SCAN_PATHS="+tc.paths, "BASELINE="+tc.baseline, "FAIL_ON="+tc.failOn,
				"SARIF_FILE="+filepath.Join(dir, "r.sarif"), "GITHUB_OUTPUT="+out,
				"GITHUB_STEP_SUMMARY=", "RUNNER_TEMP=", "JOB_SUMMARY=")
			err := cmd.Run()
			got := 0
			if ee, ok := err.(*exec.ExitError); ok {
				got = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if got != tc.code {
				t.Errorf("exit = %d, want %d (script must pass mcpx's code through)", got, tc.code)
			}
			o, _ := os.ReadFile(out) //nolint:gosec // temp file
			if !strings.Contains(string(o), "sarif="+tc.wantSarif+"\n") || !strings.Contains(string(o), "exit-code="+string(rune('0'+tc.code))+"\n") {
				t.Errorf("GITHUB_OUTPUT = %q", o)
			}
			a, _ := os.ReadFile(argsFile) //nolint:gosec // temp file
			if gotArgs := normalizeActionArgs(strings.ReplaceAll(strings.TrimSpace(string(a)), "\n", "|")); gotArgs != normalizeActionArgs(tc.wantArgs) {
				t.Errorf("args = %q, want %q", gotArgs, tc.wantArgs)
			}
		})
	}
}

func TestActionScanScriptSummary(t *testing.T) {
	sh := requireSh(t)

	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "action-scan.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{0, 1, 2} {
		t.Run("exit_"+strconv.Itoa(code), func(t *testing.T) {
			dir := t.TempDir()
			runnerTemp := t.TempDir()
			mdFile := filepath.Join(runnerTemp, "mcpx.md")
			summary := filepath.Join(dir, "summary.md")
			if err := os.WriteFile(summary, []byte("prior\n"), 0o600); err != nil { //nolint:gosec // test fixture
				t.Fatal(err)
			}
			binDir, argsFile := writeFakeMcpx(t, code, false, mdFile, true)
			cmd := exec.Command(sh, script) //nolint:gosec // fixed repo script
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"SCAN_PATHS=.mcp.json",
				"BASELINE=",
				"FAIL_ON=",
				"SARIF_FILE="+filepath.Join(dir, "r.sarif"),
				"RUNNER_TEMP="+runnerTemp,
				"GITHUB_STEP_SUMMARY="+summary,
				"JOB_SUMMARY=true",
			)
			err := cmd.Run()
			got := 0
			if ee, ok := err.(*exec.ExitError); ok {
				got = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if got != code {
				t.Errorf("exit = %d, want %d", got, code)
			}
			a, _ := os.ReadFile(argsFile) //nolint:gosec // temp file
			wantArgs := "scan|--format|sarif|--fail-on|high|--markdown-out|" + mdFile + "|--|.mcp.json"
			gotArgs := normalizeActionArgs(strings.ReplaceAll(strings.TrimSpace(string(a)), "\n", "|"))
			if gotArgs != normalizeActionArgs(wantArgs) {
				t.Errorf("args = %q, want %q", gotArgs, wantArgs)
			}
			sum, err := os.ReadFile(summary) //nolint:gosec // temp file
			if err != nil {
				t.Fatalf("read GITHUB_STEP_SUMMARY: %v", err)
			}
			if string(sum) != "prior\n## mcpx scan\n" {
				t.Errorf("GITHUB_STEP_SUMMARY = %q, want %q", sum, "prior\n## mcpx scan\n")
			}
		})
	}

	t.Run("baseline_and_stale_file_cleared", func(t *testing.T) {
		dir := t.TempDir()
		runnerTemp := t.TempDir()
		mdFile := filepath.Join(runnerTemp, "mcpx.md")
		summary := filepath.Join(dir, "summary.md")
		if err := os.WriteFile(mdFile, []byte("stale\n"), 0o600); err != nil { //nolint:gosec // test fixture
			t.Fatal(err)
		}
		// mdFile argument is "" so the fake mcpx does not rewrite mcpx.md;
		// verifying the stale file is removed and not appended.
		binDir, argsFile := writeFakeMcpx(t, 0, false, "", true)
		cmd := exec.Command(sh, script) //nolint:gosec // fixed repo script
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SCAN_PATHS=.mcp.json",
			"BASELINE=bl.json",
			"FAIL_ON=",
			"SARIF_FILE="+filepath.Join(dir, "r.sarif"),
			"RUNNER_TEMP="+runnerTemp,
			"GITHUB_STEP_SUMMARY="+summary,
			"JOB_SUMMARY=true",
		)
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		a, _ := os.ReadFile(argsFile) //nolint:gosec // temp file
		wantArgs := "scan|--format|sarif|--fail-on|high|--baseline|bl.json|--markdown-out|" + mdFile + "|--|.mcp.json"
		gotArgs := normalizeActionArgs(strings.ReplaceAll(strings.TrimSpace(string(a)), "\n", "|"))
		if gotArgs != normalizeActionArgs(wantArgs) {
			t.Errorf("args = %q, want %q", gotArgs, wantArgs)
		}
		if _, err := os.Stat(summary); !os.IsNotExist(err) {
			t.Errorf("expected stale markdown file not to be appended to summary, stat err = %v", err)
		}
	})

	for _, tc := range []struct {
		name       string
		jobSummary string
		runnerTemp string
		supportsMD bool
	}{
		{"unsupported_binary", "true", "set", false},
		{"job_summary_false", "false", "set", true},
		{"no_runner_temp", "true", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			runnerTemp := ""
			if tc.runnerTemp != "" {
				runnerTemp = t.TempDir()
			}
			summary := filepath.Join(dir, "summary.md")
			binDir, argsFile := writeFakeMcpx(t, 0, false, "", tc.supportsMD)
			cmd := exec.Command(sh, script) //nolint:gosec // fixed repo script
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"SCAN_PATHS=.mcp.json",
				"BASELINE=",
				"FAIL_ON=",
				"SARIF_FILE="+filepath.Join(dir, "r.sarif"),
				"RUNNER_TEMP="+runnerTemp,
				"GITHUB_STEP_SUMMARY="+summary,
				"JOB_SUMMARY="+tc.jobSummary,
			)
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
			a, _ := os.ReadFile(argsFile) //nolint:gosec // temp file
			wantArgs := "scan|--format|sarif|--fail-on|high|--|.mcp.json"
			if gotArgs := strings.ReplaceAll(strings.TrimSpace(string(a)), "\n", "|"); gotArgs != wantArgs {
				t.Errorf("args = %q, want %q", gotArgs, wantArgs)
			}
			if _, err := os.Stat(summary); !os.IsNotExist(err) {
				t.Errorf("expected no summary file, stat err = %v", err)
			}
		})
	}

	t.Run("real_scan_help_output", func(t *testing.T) {
		dir := t.TempDir()
		realBin := filepath.Join(dir, "mcpx-real")
		build := exec.Command("go", "build", "-o", realBin, ".") //nolint:gosec // builds current package in test
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build mcpx: %v\n%s", err, out)
		}
		binDir := t.TempDir()
		runnerTemp := t.TempDir()
		mdFile := filepath.Join(runnerTemp, "mcpx.md")
		summary := filepath.Join(dir, "summary.md")
		argsFile := filepath.Join(binDir, "args")
		wrapper := "#!/bin/sh\n" +
			"if [ \"${1:-}\" = \"scan\" ] && [ \"${2:-}\" = \"--help\" ]; then\n" +
			"  exec '" + realBin + "' scan --help\n" +
			"fi\n" +
			"printf '%s\\n' \"$@\" > '" + argsFile + "'\n" +
			"echo '{\"version\":\"2.1.0\"}'\n" +
			"echo '## mcpx scan' > '" + mdFile + "'\n"
		if err := os.WriteFile(filepath.Join(binDir, "mcpx"), []byte(wrapper), 0o700); err != nil { //nolint:gosec // test stub must be executable
			t.Fatal(err)
		}
		cmd := exec.Command(sh, script) //nolint:gosec // fixed repo script
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SCAN_PATHS=.mcp.json",
			"BASELINE=",
			"FAIL_ON=",
			"SARIF_FILE="+filepath.Join(dir, "r.sarif"),
			"RUNNER_TEMP="+runnerTemp,
			"GITHUB_STEP_SUMMARY="+summary,
			"JOB_SUMMARY=true",
		)
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		a, _ := os.ReadFile(argsFile) //nolint:gosec // temp file
		wantArgs := "scan|--format|sarif|--fail-on|high|--markdown-out|" + mdFile + "|--|.mcp.json"
		gotArgs := normalizeActionArgs(strings.ReplaceAll(strings.TrimSpace(string(a)), "\n", "|"))
		if gotArgs != normalizeActionArgs(wantArgs) {
			t.Errorf("args = %q, want %q", gotArgs, wantArgs)
		}
		sum, err := os.ReadFile(summary) //nolint:gosec // temp file
		if err != nil {
			t.Fatalf("read GITHUB_STEP_SUMMARY: %v", err)
		}
		if string(sum) != "## mcpx scan\n" {
			t.Errorf("GITHUB_STEP_SUMMARY = %q, want %q", sum, "## mcpx scan\n")
		}
	})
}

// TestActionYAML checks action.yml structure and that every third-party
// step is pinned to a full commit SHA. (actionlint only lints workflows;
// CI also runs the action through a workflow so it is exercised for real.)
func TestActionYAML(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var a struct {
		Name   string                    `yaml:"name"`
		Inputs map[string]map[string]any `yaml:"inputs"`
		Runs   struct {
			Using string `yaml:"using"`
			Steps []struct {
				ID    string            `yaml:"id"`
				Uses  string            `yaml:"uses"`
				Shell string            `yaml:"shell"`
				Env   map[string]string `yaml:"env"`
				Run   string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(data, &a); err != nil {
		t.Fatal(err)
	}
	if a.Name == "" || a.Runs.Using != "composite" {
		t.Fatalf("name/using: %q %q", a.Name, a.Runs.Using)
	}
	for _, in := range []string{"paths", "fail-on", "version", "upload-sarif", "job-summary", "baseline"} {
		if a.Inputs[in]["description"] == nil {
			t.Errorf("input %q missing or undocumented", in)
		}
	}
	if a.Inputs["fail-on"]["default"] != "high" {
		t.Errorf("fail-on default = %v, want high (the CLI default)", a.Inputs["fail-on"]["default"])
	}
	if a.Inputs["job-summary"]["default"] != "true" {
		t.Errorf("job-summary default = %v, want true", a.Inputs["job-summary"]["default"])
	}
	sha := regexp.MustCompile(`^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$`)
	uploads := 0
	foundScan := false
	for _, s := range a.Runs.Steps {
		if s.ID == "scan" {
			foundScan = true
			if s.Env["JOB_SUMMARY"] != "${{ inputs.job-summary }}" {
				t.Errorf("scan step JOB_SUMMARY = %q, want ${{ inputs.job-summary }}", s.Env["JOB_SUMMARY"])
			}
		}
		if s.Uses != "" {
			if !sha.MatchString(s.Uses) {
				t.Errorf("action %q is not pinned to a commit SHA", s.Uses)
			}
			if strings.HasPrefix(s.Uses, "github/codeql-action/upload-sarif@") {
				uploads++
			}
		}
		if s.Run != "" && s.Shell == "" {
			t.Errorf("run step without shell (required in composite actions): %q", s.Run)
		}
		if strings.Contains(s.Run, "${{") {
			t.Errorf("expression interpolated into run script (script injection risk): %q", s.Run)
		}
	}
	if !foundScan {
		t.Error("want a step with id: scan")
	}
	if uploads != 1 {
		t.Errorf("want exactly one upload-sarif step, got %d", uploads)
	}
}

func TestActionInstallScriptValidatesVersion(t *testing.T) {
	sh := requireSh(t)
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "action-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		version string
		ok      bool
	}{
		{"", false}, {"latest", false}, {"v0.2", false}, {"0.2.0", false}, {"v0.2.0; rm -rf /", false},
		{"v0.2.0 extra", false}, {"main", false},
		{"v1.0.0\n; echo pwn", false}, {"v1.0.0\n", false}, {"v1.0.0\r", false}, {"\nv1.0.0", false},
		{"v1.2.3..", false}, {"v1.2.3-..", false}, {"v1.2.3-", false}, {"v1.2.3.4", false}, {"v1.2.3-rc..1", false},
	} {
		cmd := exec.Command(sh, script) //nolint:gosec // fixed repo script
		cmd.Env = append(os.Environ(), "MCPX_VERSION_INPUT="+tc.version, "ACTION_PATH="+t.TempDir(), "BIN_DIR="+t.TempDir())
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("version %q accepted; output %s", tc.version, out)
		} else if !strings.Contains(string(out), "mcpx action:") {
			t.Errorf("version %q failed for another reason: %s", tc.version, out)
		}
	}
	// Valid forms get past validation: they fail later on the missing
	// install.sh / go module in the empty ACTION_PATH, not on the version.
	for _, v := range []string{"v0.2.0", "v1.10.3-rc.1", "source"} {
		cmd := exec.Command(sh, script) //nolint:gosec // fixed repo script
		cmd.Env = append(os.Environ(), "MCPX_VERSION_INPUT="+v, "ACTION_PATH="+t.TempDir(), "BIN_DIR="+t.TempDir())
		out, _ := cmd.CombinedOutput()
		if strings.Contains(string(out), "invalid version") || strings.Contains(string(out), "is empty") {
			t.Errorf("version %q rejected: %s", v, out)
		}
	}
}

// The workflow in docs/scanning.md is a copy of examples/ci/mcpx-scan.yml,
// which CI lints with actionlint, so the copy-paste text cannot rot.
func TestScanningDocWorkflowMatchesExample(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "docs", "scanning.md"))
	if err != nil {
		t.Fatal(err)
	}

	ex, err := os.ReadFile(filepath.Join("..", "..", "examples", "ci", "mcpx-scan.yml"))
	if err != nil {
		t.Fatal(err)
	}

	readmeText := strings.ReplaceAll(string(readme), "\r\n", "\n")
	exampleText := strings.ReplaceAll(string(ex), "\r\n", "\n")

	i := strings.Index(readmeText, "## Scan your MCP configs in CI")
	if i < 0 {
		t.Fatal("docs/scanning.md CI section missing")
	}

	if !strings.Contains(readmeText[i:], "```yaml\n"+exampleText+"```") {
		t.Error("docs/scanning.md workflow differs from examples/ci/mcpx-scan.yml; copy the file into the docs block")
	}
}

// TestPinsPointAtReleasedVersion keeps every default and copyable pin on a
// version that has a dated CHANGELOG heading, so main never points at a tag
// that does not exist yet (the v0.4.0 prep broke installs this way). Date the
// CHANGELOG heading only when the tag is pushed: that is what this checks.
func TestPinsPointAtReleasedVersion(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	released := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}`).FindAllStringSubmatch(read("CHANGELOG.md"), -1) {
		released["v"+m[1]] = true
	}
	if len(released) == 0 {
		t.Fatal("no dated release headings found in CHANGELOG.md")
	}
	// Copyable pins must also be the NEWEST release, or a user who pastes
	// them runs an old scanner with older rules (review of #279). This covers
	// the Go/Action pins and the Docker image tag; the Homebrew formula must
	// name a released version but may trail until its checksums exist.
	newest := ""
	for v := range released {
		if newest == "" || semverLess(newest, v) {
			newest = v
		}
	}
	pin := regexp.MustCompile(`(?:MCPX_VERSION=|mcpx@|such as |for example |e\.g\. |default: )\x60?(v\d+\.\d+\.\d+)|mcpx:(\d+\.\d+\.\d+)|version "(\d+\.\d+\.\d+)"|(?:Pinning \x60@|real )(v\d+\.\d+\.\d+)`)
	for _, f := range []string{"action.yml", "install.sh", "scripts/action-install.sh", "README.md", "docs/scanning.md", "docs/install.md", "docs/gateway.md", "examples/ci/mcpx-scan.yml", "packaging/homebrew/mcpx.rb"} {
		for _, m := range pin.FindAllStringSubmatch(read(strings.Split(f, "/")...), -1) {
			v := m[1] + m[2] + m[3] + m[4]
			if !strings.HasPrefix(v, "v") {
				v = "v" + v
			}
			if !released[v] {
				t.Errorf("%s mentions %s, which has no dated CHANGELOG release", f, v)
			} else if v != newest && f != "packaging/homebrew/mcpx.rb" {
				// The formula carries archive checksums, so it can only move
				// to a release after that release's checksums.txt exists; it
				// may trail the newest release, but never point past it.
				t.Errorf("%s pins %s, but the newest release is %s; bump the pin", f, v, newest)
			}
		}
	}
	sec := regexp.MustCompile(`currently (\d+\.\d+)\.x`).FindStringSubmatch(read("SECURITY.md"))
	if sec == nil {
		t.Fatal("SECURITY.md: no 'currently X.Y.x' supported-version row")
	}
	ok := false
	for v := range released {
		ok = ok || strings.HasPrefix(v, "v"+sec[1]+".")
	}
	if !ok {
		t.Errorf("SECURITY.md claims %s.x is released, but CHANGELOG has no dated release in it", sec[1])
	}
}

// semverLess reports whether a < b for "vX.Y.Z" strings.
func semverLess(a, b string) bool {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < 3; i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x < y
		}
	}
	return false
}
