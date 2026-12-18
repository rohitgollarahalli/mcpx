package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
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

A call counts as a denial when the entry says allowed=false. It counts as an
error when the gateway let it through (allowed=true) and the reply status was
400 or more; a denied call is never also an error. Error rate is errors
divided by calls. Lines that are not valid audit JSON, or have no usable
timestamp, are skipped and counted.

With --config, it also lists tools named in that config's allow_tools that
were never called in the window.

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
		cfg, err := config.Load(*configPath)
		if err != nil {
			fmt.Fprintf(stderr, "mcpx suggest: --config: %v\n", err)
			return suggestExitError
		}
		listed = map[string][]string{}
		for _, s := range cfg.Servers {
			if s.Policy != nil && len(s.Policy.AllowTools) > 0 {
				listed[s.Name] = s.Policy.AllowTools
			}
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

func writeSuggestReport(w io.Writer, rep *suggest.Report, since string, haveConfig bool, listed map[string][]string) {
	fmt.Fprintf(w, "Audit log: %d tools/call entries in the last %s, %d line(s) skipped as unusable.\n",
		rep.InWindow, since, rep.Skipped)
	if len(rep.Tools) == 0 {
		fmt.Fprintln(w, "\nNo tool calls in the window, so there is nothing to suggest.")
		return
	}

	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVER\tTOOL\tCALLS\tDENIED\tERRORS\tERROR RATE")
	for _, s := range rep.Tools {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%.0f%%\n", s.Server, s.Tool, s.Calls, s.Denied, s.Errors, s.ErrorRate()*100)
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
				fmt.Fprintf(w, "  %s: %s\n", server, t)
			}
		}
	}

	allow := rep.Allow()
	fmt.Fprintln(w, "\nSuggested allow_tools (tools called and allowed at least once; copy by hand, mcpx does not edit your config):")
	if len(allow) == 0 {
		fmt.Fprintln(w, "  (none: every call in the window was denied)")
		return
	}
	for _, server := range sortedKeys(allow) {
		fmt.Fprintf(w, "\n  # server: %s\n  allow_tools:\n", server)
		for _, t := range allow[server] {
			fmt.Fprintf(w, "    - %s\n", t)
		}
	}
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
