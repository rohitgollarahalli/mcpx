// Package integrity implements tool-schema pinning for the MCP gateway.
//
// On the first tools/list response from a backend, the gateway records a
// SHA-256 hash of each tool's full schema (name, description, and input
// schema). On subsequent responses, any tool whose schema differs from its
// pinned baseline is reported as a violation. This deterministically detects
// "rug-pull" tool mutation (post-approval definition changes), cross-server shadowing, and
// full-schema poisoning — attacks where a server silently changes a tool the
// client already approved. See https://github.com/rohitgollarahalli/mcpx ROADMAP.
//
// Hashing the entire tool object (not just the description) is deliberate:
// poisoning payloads have been demonstrated in parameter names, enums, and
// defaults, so any change to the advertised contract is worth flagging.
package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"

	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// Mode controls how the gateway reacts to a tool-schema change.
type Mode string

const (
	// ModeOff disables pinning entirely (no hashing, no overhead).
	ModeOff Mode = "off"
	// ModeWarn records baselines and reports violations but lets the
	// changed tool through unchanged.
	ModeWarn Mode = "warn"
	// ModeEnforce reports violations, drops the changed tool from the
	// advertised list and refuses tools/call to a changed or never-pinned tool.
	ModeEnforce Mode = "enforce"
)

// ParseMode maps a config string to a Mode, defaulting to ModeOff for empty
// or unrecognized values.
func ParseMode(s string) Mode {
	switch Mode(s) {
	case ModeWarn:
		return ModeWarn
	case ModeEnforce:
		return ModeEnforce
	default:
		return ModeOff
	}
}

// Violation describes a tool whose schema changed since it was first pinned.
type Violation struct {
	Server  string
	Tool    string
	OldHash string
	NewHash string
}

// Store holds the pinned baseline hashes. It is safe for concurrent use and is
// intended to be created once and shared across config hot-reloads so the
// baseline survives reloads (mirroring the metrics collector).
type Store struct {
	mu   sync.Mutex
	pins map[string]string // key: server + "\x00" + tool -> schema hash
	// views holds, per server and per view, what that view's latest
	// tools/list said (see viewState). A view is one client identity: the
	// one policy uses, "" for every client when auth is off.
	views map[string]map[string]*viewState
	// bad holds, per pinned tool, the views whose latest list showed a
	// schema that differs from the pin. A mark in any view blocks the tool
	// for every view. A list from any tracked view that shows the pinned
	// schema lifts every mark of the tool; a list that shows a changed one
	// never does, and nothing evicts a mark.
	bad map[string]map[string]bool
	// capWarned is the servers whose maxViews limit was reported.
	capWarned map[string]bool
	// chains holds the names seen so far in unfinished paginated lists,
	// keyed by server and the cursor that continues the chain.
	chains map[string]chain
	seq    uint64
	mode   Mode
}

// maxViews bounds the views (client identities) remembered per server. It is
// defense in depth: a client past it is judged as a client that has not
// listed (see CheckCallView), and its lists add no callable tools.
const maxViews = 1024

// hasControl reports whether s holds a control character (C0, DEL or C1).
func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return true
		}
	}
	return false
}

// overflowView is the view a mutation seen by an untracked client is recorded
// under, so that it still blocks the tool for everyone.
const overflowView = "\x00overflow"

// viewState is what one view's latest tools/list said.
type viewState struct {
	// listed holds the tools the view's latest complete tools/list
	// advertised (plus those of a pagination chain still in progress). A
	// pin outside it keeps its hash, so a tool that comes back changed is
	// still caught, but the tool is not callable in this view.
	listed map[string]bool
}

// chain is the set of names seen so far in an unfinished paginated list.
type chain struct {
	names map[string]bool
	seq   uint64 // creation order, for evicting the oldest
}

// maxChains bounds the unfinished paginated lists remembered per server.
const maxChains = 64

// InvalidCursor stands for a cursor that is present but not a string. A page
// carrying it, or answering a request that carried it, is of unknown place in
// its list, so it can add tools but never remove any.
const InvalidCursor = "\x00invalid"

// NewStore returns a Store operating in the given mode.
func NewStore(mode Mode) *Store {
	return &Store{pins: make(map[string]string), views: make(map[string]map[string]*viewState), bad: make(map[string]map[string]bool), capWarned: make(map[string]bool),
		chains: make(map[string]chain), mode: mode}
}

// Mode reports the store's configured mode.
func (s *Store) Mode() Mode { return s.mode }

// Enabled reports whether pinning is active (warn or enforce).
func (s *Store) Enabled() bool { return s.mode == ModeWarn || s.mode == ModeEnforce }

func key(server, tool string) string { return server + "\x00" + tool }

// Check hashes each tool's full schema and compares it against the pinned
// baseline for the given server. Tools seen for the first time are recorded
// silently and are not violations. Tools whose schema differs from the
// baseline are returned as violations; the original baseline is retained so a
// persistent mutation keeps being reported rather than silently re-pinned.
func (s *Store) Check(server string, tools []json.RawMessage) []Violation {
	return s.CheckPage(server, tools, "", "")
}

// CheckPage is Check for one page of a possibly paginated tools/list. cursor
// is the request's cursor ("" for the first page) and next is the reply's
// nextCursor ("" for the last page). A tool counts as removed only once the
// whole list is known: the tools a server leaves out of its new list stop
// being callable (CheckCall reports CallUnpinned) when the last page of a
// chain that started at the first page arrives, never on a partial page. The
// removed tool keeps its pinned hash, so it is still caught if it returns
// changed.
func (s *Store) CheckPage(server string, tools []json.RawMessage, cursor, next string) []Violation {
	return s.CheckPageView(server, "", tools, cursor, next)
}

// CheckPageView is CheckPage for the named view of the server (a client
// identity). Pinned hashes are shared by all views of a server. A view's list
// decides which tools that view may call, never another's. A schema that
// differs from its pin is remembered under the view that saw it and blocks the
// tool for all views.
func (s *Store) CheckPageView(server, view string, tools []json.RawMessage, cursor, next string) []Violation {
	if !s.Enabled() {
		return nil
	}
	var violations []Violation
	s.mu.Lock()
	defer s.mu.Unlock()
	// A tool is violating after this list if any entry for it differs from
	// its pin (a list that repeats a name must not let a clean copy hide a
	// changed one), and clean again only if every entry matches.
	seen := make(map[string]bool, len(tools))
	for _, raw := range tools {
		name := mcp.ToolName(raw)
		h := canonicalHash(raw)
		k := key(server, name)
		old, ok := s.pins[k]
		if !ok {
			s.pins[k] = h
			seen[k] = seen[k] || false
			continue
		}
		if old != h {
			violations = append(violations, Violation{Server: server, Tool: name, OldHash: old, NewHash: h})
			seen[k] = true
		} else if _, ok := seen[k]; !ok {
			seen[k] = false
		}
	}
	vs := s.view(server, view)
	markView := view
	if vs == nil {
		markView = overflowView
	}
	for k, isBad := range seen {
		if isBad {
			if s.bad[k] == nil {
				s.bad[k] = make(map[string]bool)
			}
			s.bad[k][markView] = true
		} else if vs != nil { // a client past the cap can only add marks
			delete(s.bad, k)
		}
	}
	if vs != nil {
		s.recordListed(server, view, vs, seen, cursor, next)
	}
	return violations
}

// recordListed updates the set of callable tools after one page. Callers hold
// s.mu. A chain is tracked by the cursor that continues it; a page whose
// cursor is unknown (the gateway restarted, or the chain was evicted) can add
// tools but never remove any, because the earlier pages are not known.
func (s *Store) recordListed(server, view string, vs *viewState, page map[string]bool, cursor, next string) {
	scope := server + "\x00" + view
	names := make(map[string]bool, len(page))
	for k := range page {
		names[k] = true
	}
	known := cursor == ""
	if cursor != "" {
		ck := key(scope, cursor)
		if prev, ok := s.chains[ck]; ok {
			known = true
			for k := range prev.names {
				names[k] = true
			}
			delete(s.chains, ck)
		}
	}
	if cursor == InvalidCursor {
		known = false
	}
	if next != "" && next != InvalidCursor && known {
		s.addChain(scope, next, names)
	}
	if next == "" && known {
		// The list is complete: chains left over from earlier lists are stale.
		s.dropChains(scope)
		for k := range vs.listed {
			if !names[k] {
				delete(vs.listed, k)
			}
		}
	}
	for k := range names {
		vs.listed[k] = true
	}
}

// CallStatus is the integrity verdict on a tools/call.
type CallStatus int

const (
	// CallOK: the tool is pinned and its latest advertised schema matches the
	// pin, or pinning is not in enforce mode.
	CallOK CallStatus = iota
	// CallMutated: the tool's latest advertised schema differs from its pin.
	CallMutated
	// CallUnpinned: the gateway has never seen this exact tool name in a
	// tools/list reply from the server (including: no tools/list yet).
	CallUnpinned
)

// CheckCall decides whether a tools/call may be forwarded. Only enforce mode
// ever refuses. A call is refused when the tool is not pinned (never listed,
// renamed, left out of the latest complete tools/list, or spelled differently,
// since names match exactly) or its latest advertised schema differs from the
// pin. The verdict reflects the most recent tools/list the gateway saw: a
// backend that changes a tool and is never listed again is not detected.
func (s *Store) CheckCall(server, tool string) CallStatus {
	return s.CheckCallView(server, "", tool)
}

// CheckCallView is CheckCall for the named view (a client identity). A tool is
// callable in a view when it is pinned, no view has seen it changed, and
// either it is in the view's own latest list or the view has not listed (or is
// not tracked, see maxViews) and the pin was taken at some earlier list.
func (s *Store) CheckCallView(server, view, tool string) CallStatus {
	if s.mode != ModeEnforce {
		return CallOK
	}
	k := key(server, tool)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pins[k]; !ok {
		return CallUnpinned
	}
	if own, ok := s.views[server][view]; ok && !own.listed[k] {
		return CallUnpinned
	}
	if len(s.bad[k]) > 0 {
		return CallMutated
	}
	return CallOK
}

// view returns the state of a view, creating it, or nil when the server
// already has maxViews and this is not one of them, or when the identity holds
// a control character (the view and chain keys use NUL as a separator, so such
// an identity is never tracked). Callers hold s.mu.
func (s *Store) view(server, view string) *viewState {
	vm := s.views[server]
	if vm == nil {
		vm = make(map[string]*viewState)
		s.views[server] = vm
	}
	if vs, ok := vm[view]; ok {
		return vs
	}
	if len(vm) >= maxViews || hasControl(view) {
		if len(vm) >= maxViews && !s.capWarned[server] {
			s.capWarned[server] = true
			slog.Warn("tool_integrity: more than the supported number of client identities listed tools on this server; clients past it are judged by the pinned baseline only",
				"server", server, "limit", maxViews)
		}
		return nil
	}
	vs := &viewState{listed: make(map[string]bool)}
	vm[view] = vs
	return vs
}

// Listed reports whether the latest tools/list of any view of the server advertised the tool.
// It is false for every name when pinning is off. The gateway uses it to keep
// client-chosen tool names out of metric labels.
func (s *Store) Listed(server, tool string) bool {
	if !s.Enabled() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(server, tool)
	for _, vs := range s.views[server] {
		if vs.listed[k] {
			return true
		}
	}
	return false
}

// Hash returns the canonical SHA-256 of a tool definition: the same value the
// gateway pins, independent of key order and whitespace. It lets other
// components (such as `mcpx scan` baselines) compare tools consistently.
func Hash(raw json.RawMessage) string { return canonicalHash(raw) }

// canonicalHash returns a stable SHA-256 over a tool's JSON, independent of
// key ordering or insignificant whitespace. json.Marshal sorts object keys, so
// decoding to any and re-encoding yields a canonical form. Invalid JSON hashes
// to the hash of the raw bytes (still deterministic, still change-detecting).
func canonicalHash(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err == nil {
		if b, err := json.Marshal(v); err == nil {
			sum := sha256.Sum256(b)
			return hex.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// addChain remembers an unfinished list under the cursor that continues it.
// When the server already has maxChains, the oldest one is evicted.
func (s *Store) addChain(server, next string, names map[string]bool) {
	prefix := server + "\x00"
	n, oldest, oldestKey := 0, uint64(0), ""
	for k, c := range s.chains {
		if strings.HasPrefix(k, prefix) {
			if n == 0 || c.seq < oldest {
				oldest, oldestKey = c.seq, k
			}
			n++
		}
	}
	if n >= maxChains {
		delete(s.chains, oldestKey)
	}
	s.seq++
	s.chains[key(server, next)] = chain{names: names, seq: s.seq}
}

func (s *Store) dropChains(server string) {
	prefix := server + "\x00"
	for k := range s.chains {
		if strings.HasPrefix(k, prefix) {
			delete(s.chains, k)
		}
	}
}
