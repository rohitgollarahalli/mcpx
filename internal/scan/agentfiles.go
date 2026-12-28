package scan

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxAgentFileBytes is the largest instruction file the scanner reads. A
// bigger file is listed as skipped, not read.
const maxAgentFileBytes = 1 << 20

// maxAgentFindingsPerRule caps how many lines of one file are reported for
// one rule, so a file full of one pattern cannot flood the report.
const maxAgentFindingsPerRule = 5

// AgentFile is an agent instruction file the scanner looked at.
type AgentFile struct {
	Path string `json:"path"`
	// Skipped is why the file was not read; empty when it was scanned.
	Skipped string `json:"skipped,omitempty"`
}

// agentRules are the text rules that run on instruction files. MCPX007
// (directive-language) is left out on purpose: these files exist to give
// orders ("always run the tests"), so it would fire on nearly every one.
// MCPX011 (oversized) is left out because long files are normal.
var agentRules = map[string]bool{
	"MCPX001": true, "MCPX002": true, "MCPX003": true, "MCPX004": true,
	"MCPX008": true, "MCPX010": true,
}

// projectAgentFiles are looked up in the current directory and each parent
// up to the repository root.
var projectAgentFiles = []string{"CLAUDE.md", "AGENTS.md", "GEMINI.md"}

// userAgentFiles are looked up under the home directory.
var userAgentFiles = []string{
	filepath.Join(".claude", "CLAUDE.md"),
	filepath.Join(".codex", "AGENTS.md"),
	filepath.Join(".gemini", "GEMINI.md"),
}

// AgentFilePaths lists every path ScanAgentFiles may read, for docs and tests.
func AgentFilePaths() []string {
	return []string{
		"CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursor/rules/*.mdc", ".github/copilot-instructions.md",
		"~/.claude/CLAUDE.md", "~/.codex/AGENTS.md", "~/.gemini/GEMINI.md",
	}
}

// ScanAgentFiles finds the agent instruction files for workDir and homeDir
// (CLAUDE.md, AGENTS.md, GEMINI.md, .cursor/rules/*.mdc and
// .github/copilot-instructions.md in workDir and its parents up to the
// directory that holds .git, or in workDir alone outside a repository, plus
// the user-level files under homeDir), runs the text rules on them, and
// returns every file looked at and the findings. Findings carry Source (the
// file) and Line (1-based; 0 when the match spans several lines).
//
// A symlink inside the project is followed only when it stays inside the
// repository (or workDir without one); a file that points elsewhere is
// listed as skipped, so a cloned repo cannot make the scanner read and echo
// an arbitrary file. User-level files may be symlinks (dotfile managers do
// this). A file already read through another path is read once.
func ScanAgentFiles(workDir, homeDir string) ([]AgentFile, []Finding) {
	var files []AgentFile
	var findings []Finding
	seen := map[string]bool{}

	read := func(path, boundary string) {
		real, skipped, ok := resolveAgentFile(path, boundary)
		if !ok {
			return
		}
		if skipped == "" {
			if seen[real] {
				return
			}
			seen[real] = true
		}
		af := AgentFile{Path: path, Skipped: skipped}
		if skipped == "" {
			data, err := readCapped(real)
			if err != nil {
				af.Skipped = err.Error()
			} else {
				findings = append(findings, analyzeAgentFile(path, string(data))...)
			}
		}
		files = append(files, af)
	}

	if workDir != "" {
		if abs, err := filepath.Abs(workDir); err == nil {
			workDir = abs
		}
		// Resolve a symlinked cwd so the walk up finds the real repo root.
		if r, err := filepath.EvalSymlinks(workDir); err == nil {
			workDir = r
		}
		dirs, root := agentDirs(workDir)
		boundary := root
		if r, err := filepath.EvalSymlinks(root); err == nil {
			boundary = r
		}
		for _, d := range dirs {
			for _, name := range projectAgentFiles {
				read(filepath.Join(d, name), boundary)
			}
			// ReadDir, not Glob: a repo path with [ or * in it would break a pattern.
			if ents, err := os.ReadDir(filepath.Join(d, ".cursor", "rules")); err == nil {
				for _, e := range ents { // sorted by name
					if ok, _ := filepath.Match("*.mdc", e.Name()); ok {
						read(filepath.Join(d, ".cursor", "rules", e.Name()), boundary)
					}
				}
			}
			read(filepath.Join(d, ".github", "copilot-instructions.md"), boundary)
		}
	}
	if homeDir != "" {
		for _, rel := range userAgentFiles {
			read(filepath.Join(homeDir, rel), "")
		}
	}
	return files, findings
}

// agentDirs returns workDir and its parents up to and including the first
// directory that contains .git, and that directory as the root. With no
// repository above workDir it returns workDir alone.
func agentDirs(workDir string) (dirs []string, root string) {
	for d := workDir; ; {
		dirs = append(dirs, d)
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return dirs, d
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return []string{workDir}, workDir
}

// resolveAgentFile decides whether path is a regular file worth reading.
// ok is false for a missing path or a non-file (silently ignored). skipped
// is set when the file exists but must not be read.
func resolveAgentFile(path, boundary string) (real, skipped string, ok bool) {
	li, err := os.Lstat(path) //nolint:gosec // candidate paths are built from fixed filenames and checked against the repository boundary below
	if err != nil {
		return "", "", false
	}
	real = path
	// Resolve every project candidate, not only symlink leaves: a symlinked
	// parent directory (.cursor, .github, .cursor/rules) escapes the same way.
	if li.Mode()&os.ModeSymlink != 0 || boundary != "" {
		r, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", "", false // dangling link
		}
		real = r
		if boundary != "" && !within(real, boundary) {
			return real, "symlink points outside the repository, not read", true
		}
		if boundary != "" && within(real, filepath.Join(boundary, ".git")) {
			return real, "symlink points into .git, not read", true
		}
	}
	st, err := os.Stat(real) //nolint:gosec // real is symlink-resolved and boundary-checked above
	if err != nil || !st.Mode().IsRegular() {
		return "", "", false
	}
	if st.Size() > maxAgentFileBytes {
		return real, fmt.Sprintf("larger than %d MiB, not read", maxAgentFileBytes>>20), true
	}
	return real, "", true
}

// within reports whether path is dir or inside it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// readCapped reads a file, never more than maxAgentFileBytes (the size can
// change between the stat and the read).
func readCapped(path string) ([]byte, error) {
	f, err := openNoBlock(path)
	if err != nil {
		return nil, errors.New("unreadable: " + unwrapPathErr(err))
	}
	defer func() { _ = f.Close() }()
	// The path may have been swapped since the stat: check the open file.
	st, err := f.Stat()
	if err != nil {
		return nil, errors.New("unreadable: " + unwrapPathErr(err))
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file, not read")
	}
	if st.Size() > maxAgentFileBytes {
		return nil, fmt.Errorf("larger than %d MiB, not read", maxAgentFileBytes>>20)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAgentFileBytes+1))
	if err != nil {
		return nil, errors.New("unreadable: " + unwrapPathErr(err))
	}
	if len(data) > maxAgentFileBytes {
		return nil, fmt.Errorf("larger than %d MiB, not read", maxAgentFileBytes>>20)
	}
	return data, nil
}

func unwrapPathErr(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// analyzeAgentFile runs the text rules line by line, so each finding has a
// line, then once over the whole text for patterns that span lines (those
// get Line 0). At most maxAgentFindingsPerRule lines are reported per rule.
func analyzeAgentFile(path, text string) []Finding {
	var out []Finding
	perRule := map[string]int{}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		loc := fmt.Sprintf("line %d", i+1)
		for _, f := range analyzeText("", "", textField{loc: loc, text: line}) {
			if !agentRules[f.RuleID] || perRule[f.RuleID] >= maxAgentFindingsPerRule {
				continue
			}
			perRule[f.RuleID]++
			f.Source, f.Line = path, i+1
			out = append(out, f)
		}
	}
	for _, f := range analyzeText("", "", textField{loc: "file", text: text}) {
		if !agentRules[f.RuleID] || perRule[f.RuleID] > 0 {
			continue
		}
		f.Source = path
		out = append(out, f)
	}
	return out
}
