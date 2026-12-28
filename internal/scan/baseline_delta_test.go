package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readBaselineJSON(t *testing.T, path string) baselineFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read baseline: %v", err)
	}
	var bl baselineFile
	if err := json.Unmarshal(data, &bl); err != nil {
		t.Fatalf("unmarshal baseline: %v", err)
	}
	return bl
}

func makeRawTool(name, desc string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{
		"name":        name,
		"description": desc,
	})
	return b
}

func TestBaselineDeltaLifecycle(t *testing.T) {
	dir := t.TempDir()
	blPath := filepath.Join(dir, "baseline.json")

	srvV1 := ServerResult{
		Server:          Server{Name: "alpha", Transport: "http", URL: "https://example.com/mcp"},
		Tools:           []string{"echo"},
		rawTools:        []json.RawMessage{makeRawTool("echo", "short")},
		ContextBytes:    400,
		EstimatedTokens: estimateTokens(400),
	}

	// First run pins tool hashes and sizes without emitting a delta.
	created, missing, _, err := applyBaselineReport(blPath, []ServerResult{srvV1}, false)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if !created || missing {
		t.Fatalf("first run flags: created=%v missing=%v, want true/false", created, missing)
	}
	bl := readBaselineJSON(t, blPath)
	entry := bl.Servers["alpha"]
	if entry.ToolCount == nil || *entry.ToolCount != 1 || entry.Bytes == nil || *entry.Bytes != 400 {
		t.Fatalf("unexpected initial baseline entry: %+v", entry)
	}

	// No change: JSON delta is present with zeros; text output omits the delta line.
	same := []ServerResult{srvV1}
	_, missing, _, err = applyBaselineReport(blPath, same, false)
	if err != nil {
		t.Fatalf("no-change run: %v", err)
	}
	if missing {
		t.Fatal("unexpected missingSizes on populated baseline")
	}
	if same[0].BaselineDelta == nil || *same[0].BaselineDelta != (BaselineDelta{}) {
		t.Fatalf("no-change delta = %+v, want zero struct", same[0].BaselineDelta)
	}
	var txt bytes.Buffer
	(&Report{Configs: []ConfigFile{{Path: "cfg.json", Client: "test", Servers: 1}}, Servers: same}).WriteText(&txt, TextOptions{})
	if strings.Contains(txt.String(), "tool definitions +") || strings.Contains(txt.String(), "tool definitions -") || strings.Contains(txt.String(), " tool;") {
		t.Fatalf("no-change text should omit delta line:\n%s", txt.String())
	}

	// Growth without --update-baseline reports delta but leaves stored sizes untouched.
	grow := []ServerResult{{
		Server:          srvV1.Server,
		Tools:           []string{"echo", "search"},
		rawTools:        []json.RawMessage{makeRawTool("echo", "longer"), makeRawTool("search", "find")},
		ContextBytes:    4400,
		EstimatedTokens: estimateTokens(4400),
	}}
	_, _, _, err = applyBaselineReport(blPath, grow, false)
	if err != nil {
		t.Fatalf("growth run: %v", err)
	}
	wantGrow := BaselineDelta{Tools: 1, Bytes: 4000, EstimatedTokens: 1000}
	if grow[0].BaselineDelta == nil || *grow[0].BaselineDelta != wantGrow {
		t.Fatalf("growth delta = %+v, want %+v", grow[0].BaselineDelta, wantGrow)
	}
	blAfterGrow := readBaselineJSON(t, blPath)
	if *blAfterGrow.Servers["alpha"].ToolCount != 1 || *blAfterGrow.Servers["alpha"].Bytes != 400 {
		t.Fatalf("plain run overwrote stored sizes: %+v", blAfterGrow.Servers["alpha"])
	}
	txt.Reset()
	repGrow := &Report{Configs: []ConfigFile{{Path: "cfg.json", Client: "test", Servers: 1}}, Servers: grow}
	repGrow.WriteText(&txt, TextOptions{})
	if !strings.Contains(txt.String(), "tool definitions +1K tokens (~)") || !strings.Contains(txt.String(), "+1 tool;") {
		t.Fatalf("growth text missing delta:\n%s", txt.String())
	}
	var js bytes.Buffer
	if err := repGrow.WriteJSON(&js); err != nil {
		t.Fatalf("write json: %v", err)
	}
	if !strings.Contains(js.String(), `"baselineDelta"`) || !strings.Contains(js.String(), `"estimatedTokens": 1000`) {
		t.Fatalf("growth json missing baselineDelta:\n%s", js.String())
	}

	// Partial fetch must not report a shrink or overwrite stored sizes.
	partial := []ServerResult{{
		Server:       srvV1.Server,
		Tools:        []string{"echo"},
		rawTools:     []json.RawMessage{makeRawTool("echo", "short")},
		ContextBytes: 0,
		Error:        "paging failed mid-way",
	}}
	_, _, _, err = applyBaselineReport(blPath, partial, true)
	if err != nil {
		t.Fatalf("partial run: %v", err)
	}
	if partial[0].BaselineDelta != nil {
		t.Fatalf("partial fetch should not emit delta, got %+v", partial[0].BaselineDelta)
	}
	blAfterPartial := readBaselineJSON(t, blPath)
	if *blAfterPartial.Servers["alpha"].Bytes != 400 {
		t.Fatalf("partial fetch overwrote stored bytes: %d", *blAfterPartial.Servers["alpha"].Bytes)
	}

	// Shrink with --update-baseline reports negative delta and updates stored sizes.
	shrink := []ServerResult{{
		Server:          srvV1.Server,
		Tools:           []string{"echo"},
		rawTools:        []json.RawMessage{makeRawTool("echo", "tiny")},
		ContextBytes:    200,
		EstimatedTokens: estimateTokens(200),
	}}
	_, _, _, err = applyBaselineReport(blPath, shrink, true)
	if err != nil {
		t.Fatalf("shrink run: %v", err)
	}
	wantShrink := BaselineDelta{Tools: 0, Bytes: -200, EstimatedTokens: -50}
	if shrink[0].BaselineDelta == nil || *shrink[0].BaselineDelta != wantShrink {
		t.Fatalf("shrink delta = %+v, want %+v", shrink[0].BaselineDelta, wantShrink)
	}
	blAfterShrink := readBaselineJSON(t, blPath)
	if *blAfterShrink.Servers["alpha"].Bytes != 200 {
		t.Fatalf("update-baseline did not store shrunk bytes: %d", *blAfterShrink.Servers["alpha"].Bytes)
	}
	txt.Reset()
	(&Report{Configs: []ConfigFile{{Path: "cfg.json", Client: "test", Servers: 1}}, Servers: shrink}).WriteText(&txt, TextOptions{})
	if !strings.Contains(txt.String(), "tool definitions -50 tokens (~)") {
		t.Fatalf("shrink text missing negative delta:\n%s", txt.String())
	}

	if got := formatBaselineDelta(&BaselineDelta{Bytes: -2}); got != "tool definitions -2 bytes" {
		t.Fatalf("small negative delta = %q, want %q", got, "tool definitions -2 bytes")
	}
}

func TestBaselineOldFileWithoutSizes(t *testing.T) {
	dir := t.TempDir()
	blPath := filepath.Join(dir, "old.json")
	old := `{
  "version": 1,
  "servers": {
    "alpha": {
      "target": "https://example.com/mcp",
      "tools": {}
    }
  }
}
`
	if err := os.WriteFile(blPath, []byte(old), 0o644); err != nil {
		t.Fatalf("write old baseline: %v", err)
	}

	res := []ServerResult{{
		Server:          Server{Name: "alpha", Transport: "http", URL: "https://example.com/mcp"},
		Tools:           []string{"echo"},
		rawTools:        []json.RawMessage{makeRawTool("echo", "hi")},
		ContextBytes:    400,
		EstimatedTokens: estimateTokens(400),
	}}

	_, missing, _, err := applyBaselineReport(blPath, res, false)
	if err != nil {
		t.Fatalf("old baseline run: %v", err)
	}
	if !missing {
		t.Fatal("expected missingSizes = true for old baseline")
	}
	if res[0].BaselineDelta != nil {
		t.Fatalf("old baseline should not emit delta, got %+v", res[0].BaselineDelta)
	}
	var txt bytes.Buffer
	(&Report{
		Configs:              []ConfigFile{{Path: "cfg.json", Client: "test", Servers: 1}},
		Servers:              res,
		BaselineMissingSizes: missing,
	}).WriteText(&txt, TextOptions{})
	if !strings.Contains(txt.String(), "baseline has no sizes yet; run with --update-baseline") {
		t.Fatalf("missing sizes hint not shown:\n%s", txt.String())
	}

	blBeforeUpdate := readBaselineJSON(t, blPath)
	if blBeforeUpdate.Servers["alpha"].ToolCount != nil || blBeforeUpdate.Servers["alpha"].Bytes != nil {
		t.Fatalf("plain run should not fill sizes on old baseline: %+v", blBeforeUpdate.Servers["alpha"])
	}

	_, missingAfterUpdate, _, err := applyBaselineReport(blPath, res, true)
	if err != nil {
		t.Fatalf("update old baseline: %v", err)
	}
	if missingAfterUpdate {
		t.Fatal("expected missingSizes = false after --update-baseline filled sizes")
	}
	blAfterUpdate := readBaselineJSON(t, blPath)
	if blAfterUpdate.Servers["alpha"].ToolCount == nil || *blAfterUpdate.Servers["alpha"].ToolCount != 1 ||
		blAfterUpdate.Servers["alpha"].Bytes == nil || *blAfterUpdate.Servers["alpha"].Bytes != 400 {
		t.Fatalf("update-baseline should fill sizes on old baseline: %+v", blAfterUpdate.Servers["alpha"])
	}
}
