package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/scan"
)

// Exit codes for `mcpx scan`.
const (
	scanExitOK       = 0 // no finding at or above --fail-on
	scanExitFindings = 1 // at least one finding at or above --fail-on
	scanExitError    = 2 // bad usage, or the scan could not cover every server
	scanExitSignal   = 130
)

const scanUsage = `Usage: mcpx scan [flags] [config ...]

Find the MCP servers configured in Claude Desktop, Claude Code, Cursor,
VS Code, Windsurf, Gemini CLI, Cline (or in the given config files), list
their tools, and check every tool definition for poisoning, prompt
injection, hidden Unicode, exfiltration, shadowing, and rug pulls. It also
checks the agent instruction files in the current directory, its parents up
to the repo root, and your home directory (AGENTS.md, CLAUDE.md, GEMINI.md,
Cursor rules, Copilot instructions) with the text rules; --no-agent-files
turns that off.

Also audits supported Claude Code and Codex settings files for risky
permissions and hooks. Settings are read only; hook commands are never run.

The scanner runs only the MCP handshake and tools/list; it never calls a
tool. stdio servers are started the way your client starts them (with
--clean-env, with only PATH, HOME and their own env entries; a server taken
from an mcpx config also keeps its own env_allow).

Exit status: 0 clean, 1 a finding at or above --fail-on, 2 an error,
including no MCP client configs found, unreadable/malformed settings, or
a target that could not be scanned, 130 interrupted (SIGINT or SIGTERM).

Flags:
`

// runScan implements the `mcpx scan` subcommand and returns the exit code.
func runScan(args []string, stdout, stderr io.Writer) int {
	return runScanWithManagedSettingsPath(args, stdout, stderr, "")
}

func runScanWithManagedSettingsPath(args []string, stdout, stderr io.Writer, managedSettingsPath string) int {
	fs := flag.NewFlagSet("mcpx scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text, json, sarif, or markdown")
	markdownOut := fs.String("markdown-out", "", "also write a Markdown report to this file from the same scan result (write failures only warn on stderr)")
	failOn := fs.String("fail-on", "high", "exit 1 when a finding is at or above this severity (info, low, medium, high, critical, or none)")
	minSev := fs.String("min-severity", "info", "text and markdown output: hide findings below this severity (they still count in the summary)")
	baseline := fs.String("baseline", "", "baseline file of tool hashes and per-server sizes; created on first run, later scans flag changed tools (rug pulls) and report size deltas")
	updateBaseline := fs.Bool("update-baseline", false, "with --baseline: re-pin changed tools and update stored sizes to their current definitions")
	emitConfig := fs.Bool("emit-config", false, "write an mcpx.yaml that fronts the scanned servers and denies high/critical tools, instead of a report")
	demo := fs.Bool("demo", false, "scan built-in example tools instead of local configs (no network or child processes)")
	timeout := fs.Duration("timeout", 45*time.Second, "per-request timeout for each server")
	concurrency := fs.Int("concurrency", 4, "servers to scan at once")
	cleanEnv := fs.Bool("clean-env", false, "start stdio servers with only PATH, HOME and their own env entries, not this shell's environment")
	noAgentFiles := fs.Bool("no-agent-files", false, "do not check agent instruction files or Claude Code/Codex settings")
	noColor := fs.Bool("no-color", false, "disable colored text output")
	verbose := fs.Bool("verbose", false, "list every INFO finding and show the stderr lines the scanned servers write (hidden by default)")
	fs.BoolVar(verbose, "v", false, "shorthand for --verbose")
	fs.Usage = func() {
		fmt.Fprint(stderr, scanUsage)
		fs.PrintDefaults()
	}

	paths, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return scanExitOK
		}
		return scanExitError
	}

	*format = strings.ToLower(*format)
	switch *format {
	case "text", "json", "sarif", "markdown":
	default:
		fmt.Fprintf(stderr, "mcpx scan: unknown --format %q (want text, json, sarif, or markdown)\n", *format)
		return scanExitError
	}
	failThreshold, failNever := scan.Severity(0), strings.EqualFold(*failOn, "none")
	if !failNever {
		if failThreshold, err = scan.ParseSeverity(*failOn); err != nil {
			fmt.Fprintf(stderr, "mcpx scan: --fail-on: %v\n", err)
			return scanExitError
		}
	}
	minSeverity, err := scan.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintf(stderr, "mcpx scan: --min-severity: %v\n", err)
		return scanExitError
	}
	if *updateBaseline && *baseline == "" {
		fmt.Fprintln(stderr, "mcpx scan: --update-baseline requires --baseline")
		return scanExitError
	}
	if *emitConfig && *format != "text" {
		fmt.Fprintln(stderr, "mcpx scan: --emit-config writes YAML and cannot be combined with --format")
		return scanExitError
	}
	if *timeout <= 0 || *concurrency <= 0 {
		fmt.Fprintln(stderr, "mcpx scan: --timeout and --concurrency must be positive")
		return scanExitError
	}
	if *demo && len(paths) > 0 {
		fmt.Fprintln(stderr, "mcpx scan: --demo cannot be combined with config paths")
		return scanExitError
	}
	if *demo && *emitConfig {
		fmt.Fprintln(stderr, "mcpx scan: --demo cannot be combined with --emit-config")
		return scanExitError
	}
	if *demo && *baseline != "" {
		fmt.Fprintln(stderr, "mcpx scan: --demo cannot be combined with --baseline")
		return scanExitError
	}

	outOpts := scanOutput{
		format:        *format,
		markdownOut:   *markdownOut,
		failThreshold: failThreshold,
		failNever:     failNever,
		minSeverity:   minSeverity,
		emitConfig:    *emitConfig,
		noColor:       *noColor,
		verbose:       *verbose,
	}
	if *demo {
		return writeScanReport(scan.Demo(version), stdout, stderr, outOpts)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first signal, restore default handling so a second one
	// kills the process if shutting down the servers hangs.
	go func() { <-ctx.Done(); stop() }()

	opts := scan.Options{
		Paths:               paths,
		Timeout:             *timeout,
		Concurrency:         *concurrency,
		Baseline:            *baseline,
		UpdateBaseline:      *updateBaseline,
		CleanEnv:            *cleanEnv,
		Version:             version,
		NoAgentFiles:        *noAgentFiles,
		ManagedSettingsPath: managedSettingsPath,
	}
	if *verbose && *format == "text" && !*emitConfig {
		opts.ChildStderr = stderr
	}
	// Live progress only for a human watching a terminal; it goes to stderr
	// so it never mixes into piped JSON, SARIF, or YAML.
	if *format == "text" && !*emitConfig && isTerminal(stderr) {
		opts.Progress = func(r scan.ServerResult) {
			fmt.Fprintln(stderr, progressLine(r))
		}
	}

	rep, err := scan.Run(ctx, opts)
	if ctx.Err() != nil {
		// Servers cut off mid-scan report no findings; never pass that off
		// as a clean (or partial) result.
		fmt.Fprintln(stderr, "mcpx scan: interrupted")
		return scanExitSignal
	}
	if err != nil {
		fmt.Fprintln(stderr, errLine(err))
		return scanExitError
	}

	return writeScanReport(rep, stdout, stderr, outOpts)
}

type scanOutput struct {
	format        string
	markdownOut   string
	failThreshold scan.Severity
	failNever     bool
	minSeverity   scan.Severity
	emitConfig    bool
	noColor       bool
	verbose       bool
}

func writeScanReport(rep *scan.Report, stdout, stderr io.Writer, o scanOutput) int {
	// WriteText and WriteGatewayConfig do not return errors; record the
	// first write failure so a truncated config or report is not exit 0.
	out := &errWriter{w: stdout}
	var err error
	switch {
	case o.emitConfig:
		rep.WriteGatewayConfig(out)
	case o.format == "json":
		err = rep.WriteJSON(out)
	case o.format == "sarif":
		err = rep.WriteSARIF(out)
	case o.format == "markdown":
		err = rep.WriteMarkdown(out, scan.MarkdownOptions{MinSeverity: o.minSeverity})
	default:
		rep.WriteText(out, scan.TextOptions{
			Color:       !o.noColor && scan.ColorEnabled(stdout),
			MinSeverity: o.minSeverity,
			Verbose:     o.verbose,
		})
	}
	if err == nil {
		err = out.err
	}
	if o.markdownOut != "" {
		if mdErr := writeMarkdownFile(rep, o.markdownOut, scan.MarkdownOptions{MinSeverity: o.minSeverity}); mdErr != nil {
			fmt.Fprintf(stderr, "mcpx scan: writing --markdown-out %s: %v\n", scan.SafeText(o.markdownOut), mdErr)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "mcpx scan: writing output: %v\n", err)
		return scanExitError
	}

	// An incomplete scan is reported even when findings already fail the
	// run, so the operator knows the report does not cover everything.
	incomplete := ""
	switch failed, checked := scanCoverage(rep); {
	case len(rep.Configs) == 0:
		incomplete = "no MCP client configs found (run mcpx scan --demo for a sample report)"
	case brokenConfigs(rep) > 0:
		incomplete = fmt.Sprintf("%d config file(s) could not be parsed", brokenConfigs(rep))
	case agentSettingsErrors(rep) > 0:
		incomplete = fmt.Sprintf("%d agent settings file(s) could not be read", agentSettingsErrors(rep))
	case failed > 0:
		incomplete = fmt.Sprintf("%d server(s) could not be scanned; their tools were not checked", failed)
	case checked == 0:
		incomplete = "no servers were scanned"
	}
	if incomplete != "" {
		fmt.Fprintf(stderr, "mcpx scan: %s\n", incomplete)
	}

	if !o.failNever && rep.Worst() >= o.failThreshold { // Worst is -1 with no findings
		return scanExitFindings
	}
	if incomplete != "" {
		return scanExitError
	}
	return scanExitOK
}

// writeMarkdownFile renders the Markdown report into memory first so a render
// error never touches path, then writes directly to preserve symlinks and modes.
func writeMarkdownFile(rep *scan.Report, path string, opts scan.MarkdownOptions) error {
	return writeMarkdownWith(path, func(w io.Writer) error {
		return rep.WriteMarkdown(w, opts)
	})
}

func writeMarkdownWith(path string, render func(io.Writer) error) error {
	var buf bytes.Buffer
	if err := render(&buf); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644) //nolint:gosec // user-specified output path
}

// errLine formats a scan.Run error; it can carry config or baseline paths.
func errLine(err error) string { return "mcpx scan: " + scan.SafeText(err.Error()) }

// progressLine is the live "scanned" line. The name and error come from an
// untrusted config or server, so they go through scan.SafeText.
func progressLine(r scan.ServerResult) string {
	status := fmt.Sprintf("%d tools", len(r.Tools))
	if r.Error != "" {
		status = scan.SafeText(r.Error)
	}
	return fmt.Sprintf("  scanned %s: %s", scan.SafeText(r.Name), status)
}

// scanCoverage counts servers that failed to connect or list tools, and
// servers whose tools were actually checked. Servers the scanner
// deliberately skipped (see scan.Server.Skip) count as neither.
func scanCoverage(rep *scan.Report) (failed, checked int) {
	for _, r := range rep.Servers {
		switch {
		case r.Skip != "":
		case r.Error != "":
			failed++
		default:
			checked++
		}
	}
	return failed, checked
}

// brokenConfigs counts discovered config files that could not be parsed
// (recorded with Servers == -1).
func brokenConfigs(rep *scan.Report) int {
	n := 0
	for _, c := range rep.Configs {
		if c.Servers < 0 {
			n++
		}
	}
	return n
}

// agentSettingsErrors counts settings files that could not be read or parsed.
func agentSettingsErrors(rep *scan.Report) int {
	n := 0
	for _, file := range rep.AgentSettingsFiles {
		if file.Error != "" {
			n++
		}
	}
	return n
}

// errWriter remembers the first write error and drops later writes.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}

// isTerminal reports whether w is a character device (an interactive
// terminal), independent of color preferences like NO_COLOR.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// parseInterspersed parses flags that may appear before, between, or after
// positional arguments ("mcpx scan .mcp.json --format json"), which the
// standard flag package alone stops at. A "--" ends flag parsing.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if endedOnTerminator(fs, args[:len(args)-len(rest)]) {
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// endedOnTerminator reports whether fs.Parse stopped because it consumed a
// "--" terminator as the last of the consumed args, as opposed to "--"
// being the value of a preceding flag ("--baseline --").
func endedOnTerminator(fs *flag.FlagSet, consumed []string) bool {
	n := len(consumed)
	if n == 0 || consumed[n-1] != "--" {
		return false
	}
	if n == 1 {
		return true
	}
	prev := consumed[n-2]
	if !strings.HasPrefix(prev, "-") || prev == "--" || strings.Contains(prev, "=") {
		return true
	}
	f := fs.Lookup(strings.TrimLeft(prev, "-"))
	if f == nil {
		return true
	}
	if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
		return true
	}
	return false // "--" was this flag's value
}
