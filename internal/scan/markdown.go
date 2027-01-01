package scan

import (
	"fmt"
	"io"
	"strings"
)

// MarkdownOptions controls the Markdown report.
type MarkdownOptions struct {
	// MinSeverity hides findings below it (they still count in the summary).
	MinSeverity Severity
}

// escapeCellPipes keeps an odd number of backslashes before every '|' so the
// GFM table parser cannot split the cell even inside a code span.
func escapeCellPipes(s string) string {
	if !strings.ContainsRune(s, '|') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	backslashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			backslashes++
			b.WriteByte('\\')
		case '|':
			if backslashes%2 == 1 {
				b.WriteByte('\\')
			}
			b.WriteString(`\|`)
			backslashes = 0
		default:
			backslashes = 0
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// mdCodeCell wraps untrusted table-cell text in a single GFM inline code span
// with pipes escaped for the table parser.
func mdCodeCell(s string) string {
	s = SafeText(s)
	if s == "" {
		return "(none)"
	}
	return mdCodeRaw(escapeCellPipes(s))
}

// mdCode wraps untrusted text in a GFM inline code span using a fence longer
// than any backtick run inside it, so backticks, HTML, and autolinks stay literal.
func mdCode(s string) string {
	s = SafeText(s)
	if s == "" {
		return "(none)"
	}
	return mdCodeRaw(s)
}

func mdCodeRaw(s string) string {
	maxRun, cur := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	fence := strings.Repeat("`", maxRun+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

type mdErrWriter struct {
	w   io.Writer
	err error
}

func (e *mdErrWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}

// WriteMarkdown renders the report as GitHub-Flavored Markdown with no ANSI
// color codes. Untrusted text from scanned configs and servers is passed
// through SafeText and escaped so it cannot break table structure or inject
// links, mentions, or HTML.
func (r *Report) WriteMarkdown(w io.Writer, o MarkdownOptions) error {
	out := &mdErrWriter{w: w}
	fmt.Fprintln(out, "## mcpx scan")
	fmt.Fprintln(out)

	if len(r.Configs) == 0 && len(r.Servers) == 0 && len(r.AgentFiles) == 0 && len(r.AgentSettingsFiles) == 0 && len(r.Findings) == 0 {
		fmt.Fprintln(out, "No MCP client configs found.")
		return out.err
	}

	c := r.Counts()
	failed, skipped, okTools := 0, 0, 0
	for _, s := range r.Servers {
		switch {
		case s.Skip != "":
			skipped++
		case s.Error != "":
			failed++
		default:
			okTools += len(s.Tools)
		}
	}
	unreadable := 0
	for _, cf := range r.Configs {
		if cf.Servers < 0 {
			unreadable++
		}
	}
	skippedAgent := 0
	for _, af := range r.AgentFiles {
		if af.Skipped != "" {
			skippedAgent++
		}
	}
	unreadableSettings := 0
	for _, file := range r.AgentSettingsFiles {
		if file.Error != "" {
			unreadableSettings++
		}
	}

	var parts []string
	for s := SevCritical; s >= SevInfo; s-- {
		if c[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[s], s))
		}
	}
	var gaps []string
	if failed > 0 {
		gaps = append(gaps, fmt.Sprintf("%d of %s could not be scanned", failed, plural(len(r.Servers), "server")))
	}
	if skipped > 0 {
		gaps = append(gaps, fmt.Sprintf("%d skipped", skipped))
	}
	if unreadable > 0 {
		gaps = append(gaps, plural(unreadable, "config file")+" unreadable")
	}
	if skippedAgent > 0 {
		gaps = append(gaps, plural(skippedAgent, "agent instruction file")+" skipped")
	}
	if unreadableSettings > 0 {
		gaps = append(gaps, plural(unreadableSettings, "agent settings file")+" unreadable")
	}

	var tail string
	switch {
	case len(parts) == 0:
		tail = "no findings"
	case r.Worst() == SevInfo:
		tail = "no warnings, " + plural(c[SevInfo], "info note")
	default:
		tail = strings.Join(parts, ", ")
	}

	switch {
	case len(gaps) > 0 && okTools == 0:
		fmt.Fprintf(out, "**Partial scan:** %s — no tools were inspected.", strings.Join(gaps, ", "))
	case len(gaps) > 0:
		fmt.Fprintf(out, "**Partial scan:** %s — %s inspected in the rest: %s.", strings.Join(gaps, ", "), plural(okTools, "tool"), tail)
	case len(r.Configs) == 0:
		fmt.Fprint(out, "No MCP client configs found.")
	case okTools == 0:
		fmt.Fprintf(out, "**%s:** no tools were inspected.", plural(len(r.Servers), "server"))
	case len(parts) == 0:
		fmt.Fprintf(out, "**%s, %s:** no issues found.", plural(len(r.Servers), "server"), plural(okTools, "tool"))
	case r.Worst() == SevInfo:
		fmt.Fprintf(out, "**%s, %s:** no warnings, %s.", plural(len(r.Servers), "server"), plural(okTools, "tool"), plural(c[SevInfo], "info note"))
	default:
		fmt.Fprintf(out, "**%s, %s:** %s.", plural(len(r.Servers), "server"), plural(okTools, "tool"), strings.Join(parts, ", "))
	}
	if len(r.Configs) == 1 {
		fmt.Fprintf(out, " Config: %s", mdCode(tildify(r.Configs[0].Path)))
	} else if len(r.Configs) > 1 {
		paths := make([]string, len(r.Configs))
		for i, cf := range r.Configs {
			paths[i] = mdCode(tildify(cf.Path))
		}
		fmt.Fprintf(out, " Configs: %s", strings.Join(paths, ", "))
	}
	fmt.Fprintln(out)

	ruleMap := make(map[string]Rule, len(Rules))
	for _, ru := range Rules {
		ruleMap[ru.ID] = ru
	}
	ruleCell := func(f Finding) string {
		if ru, ok := ruleMap[f.RuleID]; ok {
			return "[" + ru.Name + "](" + RuleHelpURI(ru) + ")"
		}
		return mdCodeCell(f.Rule)
	}
	findingCell := func(f Finding) string {
		msg := mdCodeCell(f.Message)
		if f.Evidence != "" {
			msg += " — " + mdCodeCell(f.Evidence)
		}
		return msg
	}
	targetCells := func(f Finding) (server, tool, where string) {
		if f.isAgentFile() {
			where = tildify(f.Source)
			if f.Line > 0 {
				where = fmt.Sprintf("%s:%d", where, f.Line)
			}
			return "agent instruction file", "-", mdCodeCell(where)
		}
		tool = "-"
		if f.Tool != "" {
			tool = mdCodeCell(f.Tool)
		}
		where = "-"
		if f.Location != "" {
			where = mdCodeCell(f.Location)
		}
		return mdCodeCell(f.Server), tool, where
	}

	var mainFindings, infoFindings []Finding
	hidden := 0
	for _, f := range r.Findings {
		if f.Severity < o.MinSeverity {
			hidden++
			continue
		}
		if f.Severity == SevInfo {
			infoFindings = append(infoFindings, f)
		} else {
			mainFindings = append(mainFindings, f)
		}
	}

	if len(mainFindings) > 0 {
		fmt.Fprintln(out)
		fmt.Fprintln(out, "| Severity | Rule | Server | Tool | Where | Finding |")
		fmt.Fprintln(out, "| --- | --- | --- | --- | --- | --- |")
		for _, f := range mainFindings {
			server, tool, where := targetCells(f)
			fmt.Fprintf(out, "| %s | %s | %s | %s | %s | %s |\n",
				f.Severity, ruleCell(f), server, tool, where, findingCell(f))
		}
	}

	if len(infoFindings) > 0 {
		fmt.Fprintln(out)
		fmt.Fprintf(out, "<details><summary>%s</summary>\n\n", plural(len(infoFindings), "info note"))
		fmt.Fprintln(out, "| Rule | Server | Tool | Where | Finding |")
		fmt.Fprintln(out, "| --- | --- | --- | --- | --- |")
		for _, f := range infoFindings {
			server, tool, where := targetCells(f)
			fmt.Fprintf(out, "| %s | %s | %s | %s | %s |\n",
				ruleCell(f), server, tool, where, findingCell(f))
		}
		fmt.Fprintln(out, "\n</details>")
	}

	var notes []string
	for _, cf := range r.Configs {
		if cf.Servers < 0 {
			reason := "unreadable"
			if cf.Error != "" {
				reason = mdCode(cf.Error)
			}
			notes = append(notes, fmt.Sprintf("Config could not be read: %s (%s)", mdCode(tildify(cf.Path)), reason))
		}
	}
	for _, s := range r.Servers {
		switch {
		case s.Skip != "":
			notes = append(notes, fmt.Sprintf("Server skipped: %s (%s)", mdCode(s.Name), mdCode(s.Skip)))
		case s.Error != "":
			notes = append(notes, fmt.Sprintf("Server could not be scanned: %s (%s)", mdCode(s.Name), mdCode(s.Error)))
		}
	}
	for _, af := range r.AgentFiles {
		if af.Skipped != "" {
			notes = append(notes, fmt.Sprintf("Agent instruction file skipped: %s (%s)", mdCode(tildify(af.Path)), mdCode(af.Skipped)))
		}
	}
	for _, file := range r.AgentSettingsFiles {
		if file.Error != "" {
			notes = append(notes, fmt.Sprintf(
				"Agent settings file could not be read: %s (%s)",
				mdCode(tildify(file.Path)),
				mdCode(file.Error),
			))
		}
	}
	if len(notes) > 0 {
		fmt.Fprintln(out)
		for _, line := range notes {
			fmt.Fprintf(out, "- %s\n", line)
		}
	}

	if hidden > 0 {
		fmt.Fprintln(out)
		fmt.Fprintf(out, "_%s below `--min-severity %s` hidden._\n", plural(hidden, "lower-severity finding"), o.MinSeverity)
	}

	return out.err
}
