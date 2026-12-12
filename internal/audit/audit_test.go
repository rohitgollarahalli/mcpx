package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func TestNewDisabled(t *testing.T) {
	l, err := New(config.AuditConfig{Enabled: false})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should not panic when logging while disabled
	l.Log(Entry{Server: "test", Method: "tools/call", Allowed: true})
}

func TestNewFileRequiresPath(t *testing.T) {
	_, err := New(config.AuditConfig{Enabled: true, Output: "file", Path: ""})
	if err == nil {
		t.Fatal("expected error when file output has no path")
	}
	if !strings.Contains(err.Error(), "path") {
		t.Errorf("error should mention path, got: %v", err)
	}
}

func TestNewFileInvalidPath(t *testing.T) {
	_, err := New(config.AuditConfig{
		Enabled: true,
		Output:  "file",
		Path:    "/nonexistent/deeply/nested/dir/audit.log",
	})
	if err == nil {
		t.Fatal("expected error for invalid file path")
	}
}

func TestNewFileValidTempPath(t *testing.T) {
	path := t.TempDir() + "/audit.log"
	l, err := New(config.AuditConfig{Enabled: true, Output: "file", Path: path})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer l.Close() // release the file handle before t.TempDir cleanup (required on Windows)
	if !l.enabled {
		t.Fatal("logger should be enabled")
	}
}

func TestNewStdoutDefault(t *testing.T) {
	l, err := New(config.AuditConfig{Enabled: true, Output: "stdout"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !l.enabled {
		t.Fatal("logger should be enabled")
	}
}

func TestNewDefaultOutputIsStdout(t *testing.T) {
	l, err := New(config.AuditConfig{Enabled: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !l.enabled {
		t.Fatal("logger should be enabled with default output")
	}
}

func TestLogDisabledNoOp(t *testing.T) {
	l := &Logger{enabled: false}
	// Should not panic
	l.Log(Entry{Server: "s", Method: "m"})
}

func TestEntryJSONSerialization(t *testing.T) {
	entry := Entry{
		Server:     "backend-1",
		Method:     "tools/call",
		Tool:       "read_file",
		ClientIP:   "127.0.0.1",
		Allowed:    true,
		DurationMs: 42,
		StatusCode: 200,
	}

	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("failed to marshal entry: %v", err)
	}

	var decoded Entry
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal entry: %v", err)
	}

	if decoded.Server != "backend-1" {
		t.Errorf("server = %q, want %q", decoded.Server, "backend-1")
	}
	if decoded.Tool != "read_file" {
		t.Errorf("tool = %q, want %q", decoded.Tool, "read_file")
	}
	if !decoded.Allowed {
		t.Error("allowed should be true")
	}
	if decoded.DurationMs != 42 {
		t.Errorf("duration_ms = %d, want 42", decoded.DurationMs)
	}
	if decoded.StatusCode != 200 {
		t.Errorf("status_code = %d, want 200", decoded.StatusCode)
	}
}

func TestEntryOmitsEmptyFields(t *testing.T) {
	entry := Entry{
		Server:  "s1",
		Method:  "initialize",
		Allowed: true,
	}

	data, _ := json.Marshal(entry)
	s := string(data)

	if strings.Contains(s, `"tool"`) {
		t.Error("empty tool should be omitted from JSON")
	}
	if strings.Contains(s, `"client_ip"`) {
		t.Error("empty client_ip should be omitted from JSON")
	}
	if strings.Contains(s, `"reason"`) {
		t.Error("empty reason should be omitted from JSON")
	}
}

func TestEntryDeniedWithReason(t *testing.T) {
	entry := Entry{
		Server:  "backend-1",
		Method:  "tools/call",
		Tool:    "dangerous_tool",
		Allowed: false,
		Reason:  "tool blocked by deny list",
	}

	data, _ := json.Marshal(entry)
	s := string(data)

	if !strings.Contains(s, `"allowed":false`) {
		t.Error("should contain allowed:false")
	}
	if !strings.Contains(s, `"reason":"tool blocked by deny list"`) {
		t.Error("should contain denial reason")
	}
}

func TestEntryRoundTrip(t *testing.T) {
	original := Entry{
		Server:     "srv",
		Method:     "tools/call",
		Tool:       "exec",
		ClientIP:   "10.0.0.1",
		Allowed:    false,
		Reason:     "rate limited",
		DurationMs: 150,
		StatusCode: 429,
	}

	data, _ := json.Marshal(original)
	var decoded Entry
	json.Unmarshal(data, &decoded)

	if decoded.Server != original.Server ||
		decoded.Method != original.Method ||
		decoded.Tool != original.Tool ||
		decoded.ClientIP != original.ClientIP ||
		decoded.Allowed != original.Allowed ||
		decoded.Reason != original.Reason ||
		decoded.DurationMs != original.DurationMs ||
		decoded.StatusCode != original.StatusCode {
		t.Errorf("round-trip mismatch:\n  got:  %+v\n  want: %+v", decoded, original)
	}
}

func logOne(t *testing.T, e Entry) (line string, got map[string]any) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.log")
	l, err := New(config.AuditConfig{Enabled: true, Output: "file", Path: path})
	if err != nil {
		t.Fatal(err)
	}
	l.Log(e)
	l.Close()
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return string(b), got
}

func TestLog_CapsToolAndReason(t *testing.T) {
	cases := []struct {
		name         string
		tool, reason string
		wantTool     string
		wantReason   string
	}{
		{"short unchanged", "echo", "denied", "echo", "denied"},
		{"exactly at limit", strings.Repeat("a", MaxToolBytes), strings.Repeat("r", MaxReasonBytes), strings.Repeat("a", MaxToolBytes), strings.Repeat("r", MaxReasonBytes)},
		{"one over", strings.Repeat("a", MaxToolBytes+1), strings.Repeat("r", MaxReasonBytes+1), strings.Repeat("a", MaxToolBytes-3) + "...", strings.Repeat("r", MaxReasonBytes-3) + "..."},
		{"3.5 MB name", strings.Repeat("x", 3_500_000), strings.Repeat("y", 3_500_000), strings.Repeat("x", MaxToolBytes-3) + "...", strings.Repeat("y", MaxReasonBytes-3) + "..."},
		// 127 ASCII bytes then a 3-byte rune straddling the limit: the rune is dropped whole.
		{"rune on the boundary", strings.Repeat("a", MaxToolBytes-4) + "€€", "ok", strings.Repeat("a", MaxToolBytes-4) + "...", "ok"},
		{"multibyte all the way", strings.Repeat("é", 500), "ok", strings.Repeat("é", (MaxToolBytes-3)/2) + "...", "ok"},
		{"invalid UTF-8", strings.Repeat("\xff", 300), "ok", "...", "ok"},
		{"empty", "", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line, got := logOne(t, Entry{Server: "s", Method: "tools/call", Tool: c.tool, Reason: c.reason})
			if len(line) > MaxToolBytes*6+MaxReasonBytes*6+400 {
				t.Errorf("entry is %d bytes", len(line))
			}
			gt, _ := got["tool"].(string)
			gr, _ := got["reason"].(string)
			if gt != c.wantTool || gr != c.wantReason {
				t.Errorf("tool=%q reason=%q, want %q / %q", trim(gt), trim(gr), trim(c.wantTool), trim(c.wantReason))
			}
			if !utf8.ValidString(gt) || !utf8.ValidString(gr) {
				t.Error("cut value is not valid UTF-8")
			}
		})
	}
}

func trim(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// Method, path and HTTP method are cut too, to at most the limit in all.
func TestLog_CapsMethodPathAndHTTPMethod(t *testing.T) {
	line, got := logOne(t, Entry{Server: "s", Method: strings.Repeat("m", 2_000_000), Path: "/" + strings.Repeat("p", 100_000), HTTPMethod: strings.Repeat("H", 5000), Tool: strings.Repeat("t", 1000), Reason: strings.Repeat("r", 5000)})
	if len(line) > 2500 {
		t.Errorf("entry is %d bytes", len(line))
	}
	for k, max := range map[string]int{"method": MaxMethodBytes, "path": MaxPathBytes, "http_method": MaxHTTPMethodBytes, "tool": MaxToolBytes, "reason": MaxReasonBytes} {
		v, _ := got[k].(string)
		if len(v) != max || !strings.HasSuffix(v, "...") {
			t.Errorf("%s: %d bytes, want exactly %d ending in ...", k, len(v), max)
		}
	}
	_, got = logOne(t, Entry{Server: "s", Method: "tools/call", Path: "/a/b", HTTPMethod: "GET"})
	if got["method"] != "tools/call" || got["path"] != "/a/b" || got["http_method"] != "GET" {
		t.Errorf("short values changed: %v", got)
	}
}
