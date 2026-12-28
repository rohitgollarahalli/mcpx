// Package audit provides structured audit logging for MCP gateway events.
package audit

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

type Logger struct {
	logger  *slog.Logger
	enabled bool
	closer  io.Closer // underlying file when output is "file"; nil otherwise
}

type Entry struct {
	Timestamp time.Time `json:"timestamp"`
	Server    string    `json:"server"`
	Method    string    `json:"method"`
	Tool      string    `json:"tool,omitempty"`
	// Path is the sub-path under the server's configured URL that the request
	// was forwarded to (no query), set only when there is one.
	Path string `json:"path,omitempty"`
	// HTTPMethod is the HTTP method of a request that is not a JSON-RPC
	// message (an empty body, a body without a method key, a GET or DELETE).
	HTTPMethod string `json:"http_method,omitempty"`
	Client     string `json:"client,omitempty"` // authenticated client identity
	ClientIP   string `json:"client_ip,omitempty"`
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason,omitempty"`
	Cache      string `json:"cache,omitempty"` // response cache outcome: "hit" or "miss"
	DurationMs int64  `json:"duration_ms,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	// DLP counts inspection.dlp findings per rule id. It never holds the
	// matched text.
	DLP map[string]int `json:"dlp,omitempty"`
	// Findings are the scan rule ids tool result inspection found in a
	// tools/call reply (inspection.tool_results), e.g. ["MCPX002"].
	Findings []string `json:"findings,omitempty"`
}

func New(cfg config.AuditConfig) (*Logger, error) {
	if !cfg.Enabled {
		return &Logger{enabled: false}, nil
	}
	var w io.Writer
	var closer io.Closer
	switch cfg.Output {
	case "file":
		if cfg.Path == "" {
			return nil, fmt.Errorf("audit: file output requires a path")
		}
		// 0600: the log holds client identities and IPs. The mode applies
		// only when the file is created; an existing file keeps its mode.
		f, err := os.OpenFile(cfg.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("audit: opening log file: %w", err)
		}
		w = f
		closer = f
	default:
		w = os.Stdout
	}
	return &Logger{logger: slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})), enabled: true, closer: closer}, nil
}

// Close releases the underlying log file, if any. It is safe to call on a
// disabled logger or one writing to stdout (both are no-ops).
func (l *Logger) Close() error {
	if l.closer == nil {
		return nil
	}
	return l.closer.Close()
}

// Enabled reports whether the logger writes entries.
func (l *Logger) Enabled() bool {
	return l.enabled
}

// Longest values written to an entry. They can carry text the client chose
// (a request may be megabytes), and a denial writes the tool name twice, so an
// entry would otherwise be as large as the request. A cut value is at most
// that many bytes in all, including the closing "...".
const (
	MaxToolBytes       = 128
	MaxReasonBytes     = 512
	MaxMethodBytes     = 128 // the JSON-RPC method
	MaxPathBytes       = 512
	MaxHTTPMethodBytes = 32
)

// capField returns s unchanged when it is at most max bytes, else a prefix of
// valid UTF-8 followed by "...", at most max bytes in all.
func capField(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max-3], "") + "..."
}

func (l *Logger) Log(entry Entry) {
	if !l.enabled {
		return
	}
	entry.Tool = capField(entry.Tool, MaxToolBytes)
	entry.Reason = capField(entry.Reason, MaxReasonBytes)
	entry.Method = capField(entry.Method, MaxMethodBytes)
	entry.Path = capField(entry.Path, MaxPathBytes)
	entry.HTTPMethod = capField(entry.HTTPMethod, MaxHTTPMethodBytes)
	a := []any{"server", entry.Server, "method", entry.Method, "allowed", entry.Allowed}
	if entry.Tool != "" {
		a = append(a, "tool", entry.Tool)
	}
	if entry.Path != "" {
		a = append(a, "path", entry.Path)
	}
	if entry.HTTPMethod != "" {
		a = append(a, "http_method", entry.HTTPMethod)
	}
	if entry.Client != "" {
		a = append(a, "client", entry.Client)
	}
	if entry.ClientIP != "" {
		a = append(a, "client_ip", entry.ClientIP)
	}
	if entry.Reason != "" {
		a = append(a, "reason", entry.Reason)
	}
	if entry.Cache != "" {
		a = append(a, "cache", entry.Cache)
	}
	if len(entry.DLP) > 0 {
		a = append(a, "dlp", entry.DLP)
	}
	if len(entry.Findings) > 0 {
		a = append(a, "findings", entry.Findings)
	}
	if entry.StatusCode != 0 {
		a = append(a, "status_code", entry.StatusCode)
	}
	if entry.DurationMs > 0 {
		a = append(a, "duration_ms", entry.DurationMs)
	}
	l.logger.Info("mcp.request", a...)
}
