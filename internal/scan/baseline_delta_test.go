package scan

import (
	"bytes"
	"context"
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

	// First run pins tool hashes and sizes without emitting a delta in JSON.
	first := []ServerResult{srvV1}
	created, missing, _, err := applyBaselineReport(blPath, first, false)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if !created || missing {
		t.Fatalf("first run flags: created=%v missing=%v, want true/false", created, missing)
	}
	var firstJS bytes.Buffer
	if err := (&Report{Configs: []ConfigFile{{Path: "cfg.json", Client: "test", Servers: 1}}, Servers: first}).WriteJSON(&firstJS); err != nil {
		t.Fatalf("write first json: %v", err)
	}
	if strings.Contains(firstJS.String(), `"baselineDelta"`) {
		t.Fatalf("first run json should omit baselineDelta:\n%s", firstJS.String())
	}
	bl := readBaselineJSON(t, blPath)
	entry := bl.Servers["alpha"]
	if entry.ToolCount == nil || *entry.ToolCount != 1 || entry.Bytes == nil || *entry.Bytes != 400 {
		t.Fatalf("unexpected initial baseline entry: %+v", entry)
	}

	// No change: JSON delta is present with zeros; text output omits the delta line and blank indented lines.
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
	if strings.Contains(txt.String(), "since baseline") || strings.Contains(txt.String(), " tool;") || strings.Contains(txt.String(), "     \n") {
		t.Fatalf("no-change text should omit delta line:\n%q", txt.String())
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
	if !strings.Contains(txt.String(), "tool definitions +1K tokens (~) since baseline") || !strings.Contains(txt.String(), "+1 tool;") {
		t.Fatalf("growth text missing delta:\n%s", txt.String())
	}
	var js bytes.Buffer
	if err := repGrow.WriteJSON(&js); err != nil {
		t.Fatalf("write json: %v", err)
	}
	if !strings.Contains(js.String(), `"baselineDelta"`) || !strings.Contains(js.String(), `"estimatedTokens": 1000`) {
		t.Fatalf("growth json missing baselineDelta:\n%s", js.String())
	}

	// Partial fetch on an existing entry must not report a delta or overwrite stored sizes.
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
	var partialJS bytes.Buffer
	if err := (&Report{Configs: []ConfigFile{{Path: "cfg.json", Client: "test", Servers: 1}}, Servers: partial}).WriteJSON(&partialJS); err != nil {
		t.Fatalf("write partial json: %v", err)
	}
	if strings.Contains(partialJS.String(), `"baselineDelta"`) {
		t.Fatalf("partial fetch json should omit baselineDelta:\n%s", partialJS.String())
	}
	blAfterPartial := readBaselineJSON(t, blPath)
	if *blAfterPartial.Servers["alpha"].Bytes != 400 {
		t.Fatalf("partial fetch overwrote stored bytes: %d", *blAfterPartial.Servers["alpha"].Bytes)
	}

	// First-sighting partial fetch must not store toolCount/bytes as nulls or zeros.
	partialNew := []ServerResult{{
		Server:       Server{Name: "beta", Transport: "http", URL: "https://example.com/beta"},
		Tools:        []string{"list"},
		rawTools:     []json.RawMessage{makeRawTool("list", "items")},
		ContextBytes: 50,
		Error:        "paging failed mid-way",
	}}
	if _, _, _, err := applyBaselineReport(blPath, partialNew, false); err != nil {
		t.Fatalf("first-sighting partial run: %v", err)
	}
	rawBL, err := os.ReadFile(blPath)
	if err != nil {
		t.Fatalf("read baseline bytes: %v", err)
	}
	var rawMap struct {
		Servers map[string]json.RawMessage `json:"servers"`
	}
	if err := json.Unmarshal(rawBL, &rawMap); err != nil {
		t.Fatalf("unmarshal raw baseline: %v", err)
	}
	betaRaw := string(rawMap.Servers["beta"])
	if strings.Contains(betaRaw, `"toolCount"`) || strings.Contains(betaRaw, `"bytes"`) {
		t.Fatalf("first-sighting partial fetch should omit toolCount and bytes from baseline json:\n%s", betaRaw)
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
	if !strings.Contains(txt.String(), "tool definitions -50 tokens (~) since baseline") {
		t.Fatalf("shrink text missing negative delta:\n%s", txt.String())
	}

	// --update-baseline refreshes stored bytes even when no tool hash changed.
	sameHashNewSize := []ServerResult{{
		Server:          srvV1.Server,
		Tools:           []string{"echo"},
		rawTools:        []json.RawMessage{makeRawTool("echo", "tiny")},
		ContextBytes:    260,
		EstimatedTokens: estimateTokens(260),
	}}
	_, _, findings, err := applyBaselineReport(blPath, sameHashNewSize, true)
	if err != nil {
		t.Fatalf("same-hash update run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no hash-change findings, got %+v", findings)
	}
	blAfterSameHash := readBaselineJSON(t, blPath)
	if *blAfterSameHash.Servers["alpha"].Bytes != 260 {
		t.Fatalf("update-baseline did not refresh bytes when hash unchanged: %d", *blAfterSameHash.Servers["alpha"].Bytes)
	}

	if got := formatBaselineDelta(&BaselineDelta{Tools: -1}); got != "-1 tool" {
		t.Fatalf("single tool shrink = %q, want %q", got, "-1 tool")
	}
	if got := formatBaselineDelta(&BaselineDelta{Bytes: -1}); got != "tool definitions -1 byte since baseline" {
		t.Fatalf("single byte shrink = %q, want %q", got, "tool definitions -1 byte since baseline")
	}
	if got := formatBaselineDelta(&BaselineDelta{Bytes: -2}); got != "tool definitions -2 bytes since baseline" {
		t.Fatalf("small negative delta = %q, want %q", got, "tool definitions -2 bytes since baseline")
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
	var oldJS bytes.Buffer
	rep := &Report{
		Configs:              []ConfigFile{{Path: "cfg.json", Client: "test", Servers: 1}},
		Servers:              res,
		BaselineMissingSizes: missing,
	}
	if err := rep.WriteJSON(&oldJS); err != nil {
		t.Fatalf("write old baseline json: %v", err)
	}
	if strings.Contains(oldJS.String(), `"baselineDelta"`) {
		t.Fatalf("old baseline json should omit baselineDelta:\n%s", oldJS.String())
	}

	rawBL, err := os.ReadFile(blPath)
	if err != nil {
		t.Fatalf("read old baseline bytes: %v", err)
	}
	if strings.Contains(string(rawBL), `"toolCount"`) || strings.Contains(string(rawBL), `"bytes"`) {
		t.Fatalf("plain run should not write toolCount/bytes into old baseline:\n%s", string(rawBL))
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

func TestBaselineOldFileHintViaRun(t *testing.T) {
	srvA := fakeHTTPServer(t, false, "")
	defer srvA.Close()
	srvB := fakeHTTPServer(t, false, "")
	defer srvB.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	cfg := `{"mcpServers":{` +
		`"a":{"url":"` + srvA.URL + `"},` +
		`"b":{"url":"` + srvB.URL + `"}` +
		`}}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	blPath := filepath.Join(dir, "baseline.json")
	old := `{
  "version": 1,
  "servers": {
    "a": {"target": "` + srvA.URL + `", "tools": {}},
    "b": {"target": "` + srvB.URL + `", "tools": {}}
  }
}
`
	if err := os.WriteFile(blPath, []byte(old), 0o644); err != nil {
		t.Fatalf("write old baseline: %v", err)
	}

	rep, err := Run(context.Background(), Options{Paths: []string{cfgPath}, Baseline: blPath})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var txt bytes.Buffer
	rep.WriteText(&txt, TextOptions{})
	const hint = "baseline has no sizes yet; run with --update-baseline"
	if got := strings.Count(txt.String(), hint); got != 1 {
		t.Fatalf("hint count = %d, want 1:\n%s", got, txt.String())
	}
	var js bytes.Buffer
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if strings.Contains(js.String(), `"baselineDelta"`) {
		t.Fatalf("old baseline Run json should omit baselineDelta:\n%s", js.String())
	}
}
