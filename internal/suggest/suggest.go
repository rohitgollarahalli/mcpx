// Package suggest reads an mcpx audit log and works out which tools were
// really used, so an allow_tools list can be built from evidence. It only
// reads: it opens no network connection and never writes a config.
package suggest

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
)

// futureSkew is how far past the current time an entry may be dated before it
// is treated as bogus rather than as clock drift.
const futureSkew = 5 * time.Minute

// timeNow is the clock; tests replace it.
var timeNow = time.Now

// maxLine is the longest audit line that is parsed. Audit entries cap their
// free-text fields, so a longer line is damage, not data: it is skipped.
const maxLine = 1 << 20

// ToolStat is the usage of one tool on one server inside the window.
type ToolStat struct {
	Server string
	Tool   string
	// Calls counts every tools/call entry, allowed or denied.
	Calls int
	// Denied counts calls the gateway refused (allowed=false).
	Denied int
	// Errors counts calls the gateway let through that came back with an HTTP
	// status of 400 or more. A denied call is not also an error.
	Errors int
}

// ErrorRate is Errors as a fraction of Calls (0 when there were no calls).
func (s ToolStat) ErrorRate() float64 {
	if s.Calls == 0 {
		return 0
	}
	return float64(s.Errors) / float64(s.Calls)
}

// Report is the result of reading one audit log.
type Report struct {
	// Tools is ranked by calls, highest first, then by server and tool name.
	Tools []ToolStat
	// Lines is the number of non-empty lines read.
	Lines int
	// Skipped counts lines that could not be used: not JSON, no usable
	// timestamp, too long, cut off, dated in the future, with no server
	// name, or with a tool name the audit log truncated. Lines outside the
	// window are not skipped lines.
	Skipped int
	// truncated holds tool names the audit log cut short, per server.
	truncated map[[2]string]bool
	// Future counts tools/call entries dated after now (plus a small skew
	// allowance). They are not counted as calls and are included in Skipped.
	Future int
	// InWindow counts tools/call entries inside the window.
	InWindow int
}

// entry is the part of an audit line that suggest needs. The gateway's log
// writes the time as "time" (slog); "timestamp" is the audit.Entry field name
// and is accepted too.
type entry struct {
	Time       *time.Time `json:"time"`
	Timestamp  *time.Time `json:"timestamp"`
	Server     string     `json:"server"`
	Method     string     `json:"method"`
	Tool       string     `json:"tool"`
	Allowed    bool       `json:"allowed"`
	StatusCode int        `json:"status_code"`
}

// Analyze reads JSON-lines audit entries from r and counts tools/call entries
// with a timestamp at or after since.
func Analyze(r io.Reader, since time.Time) (*Report, error) {
	rep := &Report{}
	stats := map[[2]string]*ToolStat{}
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, tooLong, err := readLine(br)
		if len(line) > 0 || tooLong {
			rep.Lines++
			if tooLong {
				rep.Skipped++
			} else {
				count(rep, stats, line, since)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("reading audit log: %w", err)
		}
	}
	for _, s := range stats {
		rep.Tools = append(rep.Tools, *s)
	}
	sort.Slice(rep.Tools, func(i, j int) bool {
		a, b := rep.Tools[i], rep.Tools[j]
		if a.Calls != b.Calls {
			return a.Calls > b.Calls
		}
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		return a.Tool < b.Tool
	})
	return rep, nil
}

// readLine returns one line without its newline. A line longer than maxLine
// is consumed and reported through tooLong instead of being returned.
func readLine(br *bufio.Reader) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, e := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > maxLine {
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(e, bufio.ErrBufferFull) {
			continue
		}
		err = e
		break
	}
	if tooLong {
		return nil, true, err
	}
	return []byte(strings.TrimSpace(string(buf))), false, err
}

func count(rep *Report, stats map[[2]string]*ToolStat, line []byte, since time.Time) {
	if len(line) == 0 {
		return
	}
	var e entry
	if err := json.Unmarshal(line, &e); err != nil {
		rep.Skipped++
		return
	}
	ts := e.Time
	if ts == nil {
		ts = e.Timestamp
	}
	if ts == nil || ts.IsZero() {
		rep.Skipped++
		return
	}
	if e.Method != "tools/call" || e.Tool == "" || ts.Before(since) {
		return
	}
	if ts.After(timeNow().Add(futureSkew)) {
		rep.Skipped++
		rep.Future++
		return
	}
	if e.Server == "" {
		rep.Skipped++
		return
	}
	if strings.HasSuffix(e.Tool, "...") && len(e.Tool) >= audit.MaxToolBytes-3 {
		// The audit log cut this name short, so it matches no real tool.
		rep.Skipped++
		if rep.truncated == nil {
			rep.truncated = map[[2]string]bool{}
		}
		rep.truncated[[2]string{e.Server, e.Tool}] = true
		return
	}
	key := [2]string{e.Server, e.Tool}
	s := stats[key]
	if s == nil {
		s = &ToolStat{Server: e.Server, Tool: e.Tool}
		stats[key] = s
	}
	rep.InWindow++
	s.Calls++
	switch {
	case !e.Allowed:
		s.Denied++
	case e.StatusCode >= 400:
		s.Errors++
	}
}

// Allow returns, per server, the sorted tools that had at least one
// successful call (allowed and not an error). A tool that was only ever
// denied or only ever failed is left out.
func (r *Report) Allow() map[string][]string {
	out := map[string][]string{}
	for _, s := range r.Tools {
		if s.Tool == "" || s.Calls-s.Denied-s.Errors <= 0 || !SafeName(s.Tool) {
			continue
		}
		out[s.Server] = append(out[s.Server], s.Tool)
	}
	for _, tools := range out {
		sort.Strings(tools)
	}
	return out
}

// SafeName reports whether a client-supplied name can be printed on one line
// and pasted into YAML: valid UTF-8 with no control characters (C0, DEL, C1),
// format characters (bidi overrides, zero-width, byte-order marks), line or
// paragraph separators, noncharacters or U+FFFD.
func SafeName(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Noncharacter_Code_Point, r) ||
			r == utf8.RuneError || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

// QuoteYAML returns s as a double-quoted YAML scalar that parses back to
// exactly s. s must satisfy SafeName.
func QuoteYAML(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// FailedOnly returns, per server, the tools that were let through but only
// ever came back with errors, so they are not suggested.
func (r *Report) FailedOnly() map[string][]string {
	out := map[string][]string{}
	for _, s := range r.Tools {
		if s.Errors > 0 && s.Calls-s.Denied-s.Errors <= 0 && SafeName(s.Tool) {
			out[s.Server] = append(out[s.Server], s.Tool)
		}
	}
	for _, tools := range out {
		sort.Strings(tools)
	}
	return out
}

// Truncated returns, per server, the sorted tool names the audit log cut
// short. They are not counted as calls and never suggested.
func (r *Report) Truncated() map[string][]string {
	out := map[string][]string{}
	for k := range r.truncated {
		out[k[0]] = append(out[k[0]], k[1])
	}
	for _, tools := range out {
		sort.Strings(tools)
	}
	return out
}

// Unsafe returns, per server, the tools that were called and let through but
// whose names are not safe to suggest (see SafeName).
func (r *Report) Unsafe() map[string][]string {
	out := map[string][]string{}
	for _, s := range r.Tools {
		if s.Calls-s.Denied > 0 && !SafeName(s.Tool) {
			out[s.Server] = append(out[s.Server], s.Tool)
		}
	}
	for _, tools := range out {
		sort.Strings(tools)
	}
	return out
}

// Unused returns, per server, the tools in listed that had no tools/call
// entry at all in the window (denied attempts count as calls). Servers with
// nothing unused are omitted.
func (r *Report) Unused(listed map[string][]string) map[string][]string {
	called := map[[2]string]bool{}
	for _, s := range r.Tools {
		called[[2]string{s.Server, s.Tool}] = true
	}
	out := map[string][]string{}
	for server, tools := range listed {
		for _, t := range tools {
			if !called[[2]string{server, t}] {
				out[server] = append(out[server], t)
			}
		}
		sort.Strings(out[server])
		if len(out[server]) == 0 {
			delete(out, server)
		}
	}
	return out
}

// ParseSince parses a look-back window: a whole number of days ("30d") or any
// Go duration ("36h", "1h30m"). It must be positive.
func ParseSince(s string) (time.Duration, error) {
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 || n > 36500 {
			return 0, fmt.Errorf("invalid window %q (want e.g. 30d, 36h or 90m)", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid window %q (want e.g. 30d, 36h or 90m)", s)
	}
	return d, nil
}
