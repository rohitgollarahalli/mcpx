// Package ratelimit provides request rate limiting for the MCP gateway.
// Supports global rate limits and per-tool rate limits.
package ratelimit

import (
	"io"
	"net/http"
	"sync"

	"golang.org/x/time/rate"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/httperr"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// maxToolLimiters caps how many tools get a limiter of their own. Tool names
// come from the client, so without a cap a caller could grow the map without
// bound by sending a new name each time (#109). Real servers expose far fewer
// tools than this.
const maxToolLimiters = 1024

// maxToolNameLen is the longest name kept as a map key. The MCP spec says
// tool names SHOULD be 1 to 128 characters; a longer name shares the overflow
// limiter so one stored key can't pin up to a whole request body in memory.
const maxToolNameLen = 128

type Limiter struct {
	cfg    config.RateLimitConfig
	global *rate.Limiter
	// tools holds one limiter per tool name, at most maxToolLimiters of them.
	// Names first seen after the map is full share overflow.
	tools    map[string]*rate.Limiter
	overflow *rate.Limiter
	toolsMu  sync.RWMutex
}

func New(cfg config.RateLimitConfig) *Limiter {
	l := &Limiter{cfg: cfg, tools: make(map[string]*rate.Limiter)}
	l.overflow = l.newToolLimiter()
	if cfg.RPS > 0 {
		l.global = rate.NewLimiter(rate.Limit(cfg.RPS), max(cfg.Burst, 1))
	}
	return l
}

// Middleware applies the global limit and then the per-tool limit.
func (l *Limiter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return l.Global()(l.PerTool()(next))
	}
}

// Global applies only the global limit. It never reads the request body, so
// it can sit in front of a body size cap: a request over the limit is refused
// before any of its body is read.
func (l *Limiter) Global() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if !l.cfg.Enabled {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if l.global != nil && !l.global.Allow() {
				w.Header().Set("Retry-After", "1")
				httperr.Write(w, http.StatusTooManyRequests, httperr.CodeRateLimited, "rate limit exceeded")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// PerTool applies only the per-tool limit. It reads the request body to find
// the tool name, so put a body size cap in front of it.
func (l *Limiter) PerTool() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if !l.cfg.Enabled || !l.cfg.PerTool {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					httperr.Write(w, http.StatusBadRequest, httperr.CodeBadRequest, "failed to read request")
					return
				}
				r.Body = io.NopCloser(newBytesReader(body))
				req, _ := mcp.ParseRequest(body)
				if req != nil && req.Method == mcp.MethodToolsCall {
					tc, _ := mcp.ParseToolCall(req)
					if tc != nil && !l.getToolLimiter(tc.Name).Allow() {
						w.Header().Set("Retry-After", "1")
						httperr.WriteRPC(w, http.StatusTooManyRequests, req.ID, -32000, "rate limit exceeded for tool: "+tc.Name)
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (l *Limiter) getToolLimiter(tool string) *rate.Limiter {
	if len(tool) > maxToolNameLen {
		return l.overflow
	}
	l.toolsMu.RLock()
	lim, ok := l.tools[tool]
	full := len(l.tools) >= maxToolLimiters
	l.toolsMu.RUnlock()
	if ok {
		return lim
	}
	if full {
		// The map never shrinks, so a full map stays full: skip the write lock.
		return l.overflow
	}
	l.toolsMu.Lock()
	defer l.toolsMu.Unlock()
	if lim, ok = l.tools[tool]; ok {
		return lim
	}
	if len(l.tools) >= maxToolLimiters {
		return l.overflow
	}
	lim = l.newToolLimiter()
	l.tools[tool] = lim
	return lim
}

// newToolLimiter builds a limiter with tool_rps and tool_burst, falling back
// to the global rps and burst.
func (l *Limiter) newToolLimiter() *rate.Limiter {
	rps := l.cfg.ToolRPS
	if rps <= 0 {
		rps = l.cfg.RPS
	}
	burst := l.cfg.ToolBurst
	if burst <= 0 {
		burst = max(l.cfg.Burst, 1)
	}
	return rate.NewLimiter(rate.Limit(rps), burst)
}

type bytesReader struct {
	data []byte
	pos  int
}

func newBytesReader(data []byte) *bytesReader { return &bytesReader{data: data} }
func (r *bytesReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}
