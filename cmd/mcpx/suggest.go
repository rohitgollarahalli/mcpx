package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"text/tabwriter"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/rohitgollarahalli/mcpx/internal/suggest"
)

// Exit codes for `mcpx suggest`.
const (
	suggestExitOK    = 0
	suggestExitError = 2 // bad usage, or a file could not be read
)

// suggestNow is the clock; tests replace it.
var suggestNow = time.Now

const suggestUsage = `Usage: mcpx suggest --audit <file> [flags]

Read an mcpx audit log and show which tools were really used, so you can
shrink allow_tools to match. For every server and tool in the window it
counts calls, denials and errors, ranks them, and prints a suggested
allow_tools block per server.

A tool whose every allowed call failed is listed as "only failed calls" and
not suggested; a suggestion needs at least one successful call. --config reads
only the file: it does not fetch spec URLs or resolve ${env:...} secrets.

A call counts as a denial when the entry says allowed=false. That includes
calls blocked by result inspection (logged allowed=false with status 200). An
allowed call with no status code counts as a success. It counts as an
error when the gateway let it through (allowed=true) and the reply status was
400 or more; a denied call is never also an error. Error rate is errors
divided by calls. Lines that are not valid audit JSON (for example other log
output when audit.output is stdout), have no usable timestamp or server name,
or are dated in the future are skipped and counted as unusable. Tool names with
control characters are listed as skipped, never suggested.

With --config, it also lists tools named in that config's server-level
policy.allow_tools that were never called in the window. Per-client overrides
(clients.*.servers.*.policy) are not considered.

suggest only reads files. It makes no network connection and never edits
your config: copy the block you want by hand.

Exit status: 0 on success, 2 on bad usage or an unreadable file.

Flags:
`

// runSuggest implements the `mcpx suggest` subcommand and returns the exit code.
func runSuggest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcpx suggest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	auditPath := fs.String("audit", "", "audit log file, one JSON entry per line (required)")
	since := fs.String("since", "30d", "look back this far from now: days (30d) or a Go duration (36h)")
	configPath := fs.String("config", "", "mcpx config file; also lists allow_tools entries that were never called")
	fs.Usage = func() {
		fmt.Fprint(stderr, suggestUsage)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return suggestExitOK
		}
		return suggestExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "mcpx suggest: unexpected argument %q\n", fs.Arg(0))
		return suggestExitError
	}
	if *auditPath == "" {
		fmt.Fprintln(stderr, "mcpx suggest: --audit is required")
		return suggestExitError
	}
	window, err := suggest.ParseSince(*since)
	if err != nil {
		fmt.Fprintf(stderr, "mcpx suggest: --since: %v\n", err)
		return suggestExitError
	}

	var listed map[string][]string
	if *configPath != "" {
		listed, err = readAllowLists(*configPath)
		if err != nil {
			fmt.Fprintf(stderr, "mcpx suggest: --config: %v\n", err)
			return suggestExitError
		}
	}

	f, err := os.Open(*auditPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpx suggest: %v\n", err)
		return suggestExitError
	}
	defer func() { _ = f.Close() }()
	rep, err := suggest.Analyze(f, suggestNow().Add(-window))
	if err != nil {
		fmt.Fprintf(stderr, "mcpx suggest: %v\n", err)
		return suggestExitError
	}

	out := bufio.NewWriter(stdout)
	defer func() { _ = out.Flush() }()
	writeSuggestReport(out, rep, *since, *configPath != "", listed)
	return suggestExitOK
}

// readAllowLists reads only server names and server-level policy.allow_tools
// from a config file. It does not validate the config, fetch spec URLs or
// resolve ${env:...} / ${file:...} references, so it needs nothing but the file.
func readAllowLists(path string) (map[string][]string, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Servers []struct {
			Name   string `yaml:"name"`
			Policy *struct {
				AllowTools []string `yaml:"allow_tools"`
			} `yaml:"policy"`
		} `yaml:"servers"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	listed := map[string][]string{}
	for _, s := range doc.Servers {
		if s.Policy != nil && len(s.Policy.AllowTools) > 0 {
			listed[s.Name] = s.Policy.AllowTools
		}
	}
	return listed, nil
}

func writeSuggestReport(w io.Writer, rep *suggest.Report, since string, haveConfig bool, listed map[string][]string) {
	fmt.Fprintf(w, "Audit log: %d tools/call entries in the last %s, %d line(s) skipped as unusable (%d dated in the future).\n",
		rep.InWindow, since, rep.Skipped, rep.Future)
	if len(rep.Tools) == 0 {
		fmt.Fprintln(w, "\nNo tool calls in the window, so there is nothing to suggest.")
		writeSkippedNames(w, rep)
		return
	}

	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVER\tTOOL\tCALLS\tDENIED\tERRORS\tERROR RATE")
	for _, s := range rep.Tools {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%.0f%%\n", showName(s.Server), showName(s.Tool), s.Calls, s.Denied, s.Errors, s.ErrorRate()*100)
	}
	_ = tw.Flush()

	if haveConfig {
		unused := rep.Unused(listed)
		fmt.Fprintln(w, "\nListed in allow_tools but never called in the window:")
		if len(unused) == 0 {
			fmt.Fprintln(w, "  (none)")
		}
		for _, server := range sortedKeys(unused) {
			for _, t := range unused[server] {
				fmt.Fprintf(w, "  %s: %s\n", showName(server), showName(t))
			}
		}
	}

	allow := rep.Allow()
	fmt.Fprintln(w, "\nSuggested allow_tools (tools called and allowed at least once; copy by hand, mcpx does not edit your config):")
	if len(allow) == 0 {
		fmt.Fprintln(w, "  (none: no tool had a successful call in the window)")
		writeSkippedNames(w, rep)
		return
	}
	for _, server := range sortedKeys(allow) {
		fmt.Fprintf(w, "\n  # server: %s\n  allow_tools:\n", showName(server))
		for _, t := range allow[server] {
			fmt.Fprintf(w, "    - %s\n", suggest.QuoteYAML(t))
		}
	}
	writeSkippedNames(w, rep)
}

func writeSkippedNames(w io.Writer, rep *suggest.Report) {
	if failed := rep.FailedOnly(); len(failed) > 0 {
		fmt.Fprintln(w, "\nOnly failed calls, not suggested:")
		for _, server := range sortedKeys(failed) {
			for _, t := range failed[server] {
				fmt.Fprintf(w, "  %s: %s\n", showName(server), showName(t))
			}
		}
	}
	if unsafe := rep.Unsafe(); len(unsafe) > 0 {
		fmt.Fprintln(w, "\nSkipped: unsafe tool name (control or format characters; not suggested):")
		for _, server := range sortedKeys(unsafe) {
			for _, t := range unsafe[server] {
				fmt.Fprintf(w, "  %s: %q\n", showName(server), t)
			}
		}
	}
	if trunc := rep.Truncated(); len(trunc) > 0 {
		fmt.Fprintln(w, "\nSkipped: tool name truncated in the audit log (not counted, not suggested):")
		for _, server := range sortedKeys(trunc) {
			for _, t := range trunc[server] {
				fmt.Fprintf(w, "  %s: %s\n", showName(server), showName(t))
			}
		}
	}
}

// showName makes a client-supplied name safe to print on one line: names with
// control characters are shown %q-escaped.
func showName(s string) string {
	if suggest.SafeName(s) {
		return s
	}
	return fmt.Sprintf("%q", s)
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
