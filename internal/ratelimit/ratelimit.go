// Package ratelimit provides request rate limiting for the MCP gateway.
// Supports global rate and concurrency limits and per-tool rate limits.
package ratelimit

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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

// maxToolNameLen is the longest name, in bytes, kept as a map key. The MCP
// spec says tool names SHOULD be 1 to 128 characters from an ASCII set; a
// longer name shares the overflow limiter so one stored key can't pin up to a
// whole request body in memory.
const maxToolNameLen = 128

// sweepInterval is the least time between two sweeps of a full table.
const sweepInterval = time.Second

type Limiter struct {
	cfg    config.RateLimitConfig
	global *rate.Limiter
	// tools holds one limiter per tool name, at most maxToolLimiters of them.
	// When the table is full, a sweep drops entries whose bucket has refilled
	// (they behave exactly like a new limiter), at most once per
	// sweepEvery. Names that still find no room share overflow.
	tools      map[string]*rate.Limiter
	overflow   *rate.Limiter
	toolsMu    sync.RWMutex
	lastSweep  time.Time
	sweepEvery time.Duration
}

func New(cfg config.RateLimitConfig) *Limiter {
	l := &Limiter{cfg: cfg, tools: make(map[string]*rate.Limiter), sweepEvery: sweepInterval}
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
			body, err := readBodyAndReset(r)
			if err != nil {
				httperr.Write(w, http.StatusBadRequest, httperr.CodeBadRequest, "failed to read request body")
				return
			}

			if body != nil {
				req, _ := mcp.ParseRequest(body)
				if req != nil && req.Method == mcp.MethodToolsCall {
					tc, _ := mcp.ParseToolCall(req)
					if tc != nil && !l.getToolLimiter(tc.Name).Allow() {
						w.Header().Set("Retry-After", "1")
						httperr.WriteRPC(w, http.StatusTooManyRequests, req.ID, -32000, "rate limit exceeded for tool: "+quoteToolName(tc.Name))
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
	now := time.Now()
	l.toolsMu.RLock()
	lim, ok := l.tools[tool]
	// A full table only frees room in a sweep, so until the next sweep is
	// due an unknown name can go to overflow without the write lock.
	noRoom := len(l.tools) >= maxToolLimiters && now.Sub(l.lastSweep) < l.sweepEvery
	l.toolsMu.RUnlock()
	if ok {
		return lim
	}
	if noRoom {
		return l.overflow
	}
	l.toolsMu.Lock()
	defer l.toolsMu.Unlock()
	if lim, ok = l.tools[tool]; ok {
		return lim
	}
	if len(l.tools) >= maxToolLimiters && now.Sub(l.lastSweep) >= l.sweepEvery {
		l.sweepLocked(now)
	}
	if len(l.tools) >= maxToolLimiters {
		return l.overflow
	}
	lim = l.newToolLimiter()
	l.tools[tool] = lim
	return lim
}

// sweepLocked drops limiters whose bucket is full again. Such a limiter is
// indistinguishable from a new one, so dropping it changes no decision; it
// only frees room, so names sent once and then left idle can't hold the
// table and push real tools into overflow. A request that fetched the old
// limiter just before the sweep may still take its token from it, so a sweep
// can give at most one extra token per such in-flight request. Callers hold
// toolsMu for writing.
func (l *Limiter) sweepLocked(now time.Time) {
	l.lastSweep = now
	for name, lim := range l.tools {
		if lim.TokensAt(now) >= float64(lim.Burst()) {
			delete(l.tools, name)
		}
	}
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

// quoteToolName returns the name for an error message, cut to the longest
// name that gets its own limiter so a huge name isn't echoed back in full.
func quoteToolName(name string) string {
	if len(name) <= maxToolNameLen {
		return name
	}
	return strings.ToValidUTF8(name[:maxToolNameLen], "") + "..."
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

// inFlightTracker is independent of token buckets so even requests admitted
// with rate limiting disabled count when a later reload enables the cap.
type inFlightTracker struct {
	active atomic.Int64
}

func (f *inFlightTracker) wrap(limit int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The body limit has already buffered this request. Classify that
			// bounded copy before admission so slow uploads hold no slots and
			// responses and notifications can unblock calls at a full cap.
			body, err := readBodyAndReset(r)
			if err != nil {
				httperr.Write(w, http.StatusBadRequest, httperr.CodeBadRequest, "failed to read request body")
				return
			}

			if r.Method == http.MethodGet && len(body) > 0 {
				httperr.Write(w, http.StatusBadRequest, httperr.CodeBadRequest, "GET requests must not have a body")
				return
			}
			if mcp.RequiresInFlightSlot(body) {
				if !f.tryAcquire(limit) {
					w.Header().Set("Retry-After", "1")
					httperr.Write(w, http.StatusTooManyRequests, httperr.CodeRateLimited, "rate limit exceeded")
					return
				}
				defer f.active.Add(-1)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// tryAcquire claims a slot without queuing. The retry only handles another
// request changing the count between the capacity check and the increment.
func (f *inFlightTracker) tryAcquire(limit int) bool {
	for {
		n := f.active.Load()
		if limit > 0 && n >= int64(limit) {
			return false
		}
		if f.active.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func effectiveMaxInFlight(cfg *config.RateLimitConfig) int {
	if cfg == nil || !cfg.Enabled {
		return 0
	}
	return cfg.MaxInFlight
}

func readBodyAndReset(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}

	r.Body = io.NopCloser(newBytesReader(body))
	return body, nil
}

// Keeper hands out the limiter of the current config and carries bucket state
// over a config reload: a limiter whose settings did not change keeps its
// tokens, so a reload does not refill buckets that clients have emptied. It is
// safe for concurrent use; a nil Keeper builds fresh, independent state.
// Concurrency tracking is shared independently of the token-bucket config.
type Keeper struct {
	mu       sync.Mutex
	cur      *Limiter
	inFlight inFlightTracker
}

// NewKeeper returns an empty Keeper.
func NewKeeper() *Keeper { return &Keeper{} }

// InFlight tracks JSON-RPC requests even when cfg is nil or disabled, and
// enforces its cap only when enabled. Responses, id-less notifications/
// messages and empty listener or teardown messages are exempt. Other methods
// count even without an id. GET bodies are rejected.
// Install it once after the body limit has read and bounded the entire body,
// and before PerTool. Global must run before the body limit.
// Each handler captures its own limit; active counts survive config reloads.
// A nil Keeper creates an independent tracker for this handler.
func (k *Keeper) InFlight(cfg *config.RateLimitConfig) func(http.Handler) http.Handler {
	limit := effectiveMaxInFlight(cfg)
	if k == nil {
		return new(inFlightTracker).wrap(limit)
	}
	return k.inFlight.wrap(limit)
}

// For returns the limiter for cfg. The global bucket is reused when rps and
// burst are unchanged, and the per-tool buckets (and the shared overflow
// bucket) when tool_rps and tool_burst, or the rps and burst they fall back
// to, are unchanged. Anything that changed starts full, as a new limiter does.
func (k *Keeper) For(cfg config.RateLimitConfig) *Limiter {
	if k == nil {
		return New(cfg)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	l := New(cfg)
	if prev := k.cur; prev != nil {
		if cfg.RPS == prev.cfg.RPS && max(cfg.Burst, 1) == max(prev.cfg.Burst, 1) && prev.global != nil {
			l.global = prev.global
		}
		if toolParams(cfg) == toolParams(prev.cfg) {
			prev.toolsMu.RLock()
			for name, lim := range prev.tools {
				l.tools[name] = lim
			}
			prev.toolsMu.RUnlock()
			l.overflow = prev.overflow
		}
	}
	k.cur = l
	return l
}

// toolParams is what a per-tool bucket is built from.
func toolParams(c config.RateLimitConfig) [2]float64 {
	rps := c.ToolRPS
	if rps <= 0 {
		rps = c.RPS
	}
	burst := float64(c.ToolBurst)
	if c.ToolBurst <= 0 {
		burst = float64(max(c.Burst, 1))
	}
	return [2]float64{float64(rps), burst}
}
