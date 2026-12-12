package integrity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

func tool(name, desc string) json.RawMessage {
	return json.RawMessage(`{"name":"` + name + `","description":"` + desc + `"}`)
}

func TestParseMode(t *testing.T) {
	cases := map[string]Mode{
		"warn":    ModeWarn,
		"enforce": ModeEnforce,
		"off":     ModeOff,
		"":        ModeOff,
		"bogus":   ModeOff,
	}
	for in, want := range cases {
		if got := ParseMode(in); got != want {
			t.Errorf("ParseMode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStoreDisabled(t *testing.T) {
	s := NewStore(ModeOff)
	if s.Enabled() {
		t.Fatal("off store should not be enabled")
	}
	if v := s.Check("srv", []json.RawMessage{tool("a", "x")}); v != nil {
		t.Fatalf("disabled store should return no violations, got %v", v)
	}
}

func TestStoreFirstSeenNoViolation(t *testing.T) {
	s := NewStore(ModeWarn)
	v := s.Check("srv", []json.RawMessage{tool("a", "x"), tool("b", "y")})
	if len(v) != 0 {
		t.Fatalf("first sighting should record baselines, not violate; got %d violations", len(v))
	}
}

func TestStoreStableNoViolation(t *testing.T) {
	s := NewStore(ModeWarn)
	s.Check("srv", []json.RawMessage{tool("a", "x")})
	v := s.Check("srv", []json.RawMessage{tool("a", "x")})
	if len(v) != 0 {
		t.Fatalf("unchanged schema should not violate; got %v", v)
	}
}

func TestStoreDetectsMutation(t *testing.T) {
	s := NewStore(ModeWarn)
	s.Check("srv", []json.RawMessage{tool("a", "original")})
	v := s.Check("srv", []json.RawMessage{tool("a", "MUTATED")})
	if len(v) != 1 {
		t.Fatalf("expected 1 violation for mutated tool, got %d", len(v))
	}
	if v[0].Tool != "a" || v[0].Server != "srv" {
		t.Errorf("unexpected violation target: %+v", v[0])
	}
	if v[0].OldHash == v[0].NewHash || v[0].OldHash == "" || v[0].NewHash == "" {
		t.Errorf("expected differing non-empty hashes, got old=%q new=%q", v[0].OldHash, v[0].NewHash)
	}
}

func TestStoreCanonicalizesKeyOrder(t *testing.T) {
	s := NewStore(ModeWarn)
	s.Check("srv", []json.RawMessage{json.RawMessage(`{"name":"a","description":"x"}`)})
	// Same content, different key order — must not be flagged as a mutation.
	v := s.Check("srv", []json.RawMessage{json.RawMessage(`{"description":"x","name":"a"}`)})
	if len(v) != 0 {
		t.Fatalf("key-order-only change must not violate; got %v", v)
	}
}

func TestStorePersistentMutationKeepsReporting(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("srv", []json.RawMessage{tool("a", "original")})
	if v := s.Check("srv", []json.RawMessage{tool("a", "MUTATED")}); len(v) != 1 {
		t.Fatalf("first mutated check: want 1 violation, got %d", len(v))
	}
	// Baseline is retained, so the same mutation is reported again rather than
	// silently accepted.
	if v := s.Check("srv", []json.RawMessage{tool("a", "MUTATED")}); len(v) != 1 {
		t.Fatalf("repeated mutated check: want 1 violation, got %d", len(v))
	}
}

func TestStorePerServerIsolation(t *testing.T) {
	s := NewStore(ModeWarn)
	s.Check("srv1", []json.RawMessage{tool("a", "x")})
	// Same tool name on a different server is a distinct pin (first sighting).
	if v := s.Check("srv2", []json.RawMessage{tool("a", "y")}); len(v) != 0 {
		t.Fatalf("different server should be a fresh baseline; got %v", v)
	}
}

func TestCheckCall(t *testing.T) {
	tool := func(desc string) json.RawMessage {
		return json.RawMessage(`{"name":"t","description":"` + desc + `"}`)
	}
	s := NewStore(ModeEnforce)
	if got := s.CheckCall("a", "t"); got != CallUnpinned {
		t.Fatalf("before any list = %v, want CallUnpinned", got)
	}
	s.Check("a", []json.RawMessage{tool("x")})
	if got := s.CheckCall("a", "t"); got != CallOK {
		t.Fatalf("pinned = %v, want CallOK", got)
	}
	if got := s.CheckCall("a", "T"); got != CallUnpinned {
		t.Fatalf("case variant = %v, want CallUnpinned", got)
	}
	if got := s.CheckCall("b", "t"); got != CallUnpinned {
		t.Fatalf("other server = %v, want CallUnpinned", got)
	}
	s.Check("a", []json.RawMessage{tool("y")})
	if got := s.CheckCall("a", "t"); got != CallMutated {
		t.Fatalf("mutated = %v, want CallMutated", got)
	}
	// A list that repeats the name must not let a clean copy hide a changed one.
	s.Check("a", []json.RawMessage{tool("x"), tool("y")})
	if got := s.CheckCall("a", "t"); got != CallMutated {
		t.Fatalf("duplicate entries = %v, want CallMutated", got)
	}
	s.Check("a", []json.RawMessage{tool("x")})
	if got := s.CheckCall("a", "t"); got != CallOK {
		t.Fatalf("restored = %v, want CallOK", got)
	}
	// Only enforce mode ever refuses.
	for _, m := range []Mode{ModeOff, ModeWarn} {
		w := NewStore(m)
		if got := w.CheckCall("a", "t"); got != CallOK {
			t.Errorf("%s: %v, want CallOK", m, got)
		}
	}
}

func named(names ...string) []json.RawMessage {
	var out []json.RawMessage
	for _, n := range names {
		out = append(out, tool(n, "d"))
	}
	return out
}

func TestCheckCall_ToolOmittedFromNextListIsUnpinned(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x", "y"))
	s.Check("a", named("y"))
	if got := s.CheckCall("a", "x"); got != CallUnpinned {
		t.Fatalf("omitted tool = %v, want CallUnpinned", got)
	}
	if got := s.CheckCall("a", "y"); got != CallOK {
		t.Fatalf("listed tool = %v, want CallOK", got)
	}
	// Omission does not forget the hash: coming back changed is caught,
	// coming back unchanged is callable again.
	if v := s.Check("a", []json.RawMessage{tool("x", "other"), tool("y", "d")}); len(v) != 1 {
		t.Fatalf("returned changed tool: %d violations, want 1", len(v))
	}
	if got := s.CheckCall("a", "x"); got != CallMutated {
		t.Fatalf("returned changed = %v, want CallMutated", got)
	}
	s.Check("a", named("x", "y"))
	if got := s.CheckCall("a", "x"); got != CallOK {
		t.Fatalf("returned unchanged = %v, want CallOK", got)
	}
}

func TestCheckCall_ChangedThenOmittedIsUnpinned(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x", "y"))
	s.Check("a", []json.RawMessage{tool("x", "evil"), tool("y", "d")})
	s.Check("a", named("y"))
	if got := s.CheckCall("a", "x"); got != CallUnpinned {
		t.Fatalf("changed then omitted = %v, want CallUnpinned", got)
	}
}

func TestCheckCall_OmissionIsPerServer(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x"))
	s.Check("b", named("x"))
	s.Check("b", named("y"))
	if got := s.CheckCall("a", "x"); got != CallOK {
		t.Fatalf("other server's list dropped the pin: %v", got)
	}
}

func TestCheckCall_PartialPageDoesNotDropPins(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x", "y", "z"))
	// New list in two pages: z is gone, x and y move around.
	s.CheckPage("a", named("y"), "", "c1")
	for _, n := range []string{"x", "y", "z"} {
		if got := s.CheckCall("a", n); got != CallOK {
			t.Fatalf("%s after page 1 of 2 = %v, want CallOK (list incomplete)", n, got)
		}
	}
	s.CheckPage("a", named("x"), "c1", "")
	if got := s.CheckCall("a", "z"); got != CallUnpinned {
		t.Fatalf("z after complete list = %v, want CallUnpinned", got)
	}
	for _, n := range []string{"x", "y"} {
		if got := s.CheckCall("a", n); got != CallOK {
			t.Fatalf("%s = %v, want CallOK", n, got)
		}
	}
}

func TestCheckCall_PageWithUnknownCursorOnlyAdds(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x", "y"))
	// A continuation page whose first page the gateway never saw (restart,
	// eviction) must not drop anything.
	s.CheckPage("a", named("z"), "stale", "")
	for _, n := range []string{"x", "y", "z"} {
		if got := s.CheckCall("a", n); got != CallOK {
			t.Fatalf("%s = %v, want CallOK", n, got)
		}
	}
}

func TestCheckCall_AbandonedChainDoesNotDrop(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x", "y"))
	s.CheckPage("a", named("x"), "", "c1") // client never fetches page 2
	if got := s.CheckCall("a", "y"); got != CallOK {
		t.Fatalf("y after abandoned chain = %v, want CallOK", got)
	}
}

func TestCheckCall_StaleChainCannotPrune(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x", "y"))
	s.CheckPage("a", named("x"), "", "c1") // abandoned
	s.Check("a", named("x", "y", "z"))     // a complete list replaces everything
	s.CheckPage("a", named("y"), "c1", "") // old cursor resumed: unknown now
	if got := s.CheckCall("a", "z"); got != CallOK {
		t.Fatalf("z = %v, want CallOK: a stale chain must not prune", got)
	}
}

func TestCheckCall_InvalidCursorsOnlyAdd(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x", "y"))
	s.CheckPage("a", named("z"), InvalidCursor, "")
	s.CheckPage("a", named("z"), "", InvalidCursor)
	for _, n := range []string{"x", "y", "z"} {
		if got := s.CheckCall("a", n); got != CallOK {
			t.Fatalf("%s = %v, want CallOK", n, got)
		}
	}
}

func TestChains_BoundedPerServer(t *testing.T) {
	s := NewStore(ModeEnforce)
	for i := 0; i < 1000; i++ {
		s.CheckPage("a", named("x"), "", fmt.Sprintf("c%d", i))
	}
	if len(s.chains) > maxChains {
		t.Fatalf("%d chains kept, want at most %d", len(s.chains), maxChains)
	}
}

func TestCheckPage_Concurrent(t *testing.T) {
	s := NewStore(ModeEnforce)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				c := fmt.Sprintf("c%d-%d", i, j)
				s.CheckPage("a", named("x"), "", c)
				s.CheckPage("a", named("y"), c, "")
				s.CheckCall("a", "x")
			}
		}(i)
	}
	wg.Wait()
}

func TestChains_EvictOldestOnly(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.Check("a", named("x", "y", "z"))
	s.CheckPage("a", named("x"), "", "legit")
	for i := 0; i < 200; i++ {
		s.CheckPage("a", named("x"), "", fmt.Sprintf("c%d", i))
	}
	// 200 newer chains evicted the oldest ones, so "legit" is gone and its
	// page can only add, never drop.
	s.CheckPage("a", named("x", "y"), "legit", "")
	if got := s.CheckCall("a", "z"); got != CallOK {
		t.Fatalf("z = %v, want CallOK", got)
	}
}

func TestViews_NarrowerListOfOneViewDoesNotUnlistInAnother(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.CheckPageView("srv", "alice", named("echo", "secret"), "", "")
	s.CheckPageView("srv", "bob", named("echo"), "", "")
	if got := s.CheckCallView("srv", "alice", "secret"); got != CallOK {
		t.Errorf("alice secret = %v, want CallOK", got)
	}
	if got := s.CheckCallView("srv", "bob", "secret"); got != CallUnpinned {
		t.Errorf("bob secret = %v, want CallUnpinned", got)
	}
	if got := s.CheckCallView("srv", "bob", "echo"); got != CallOK {
		t.Errorf("bob echo = %v, want CallOK", got)
	}
}

// A view's own list can drop a tool (and bring it back) without touching
// another view.
func TestViews_RemovalAndReturnWithinOneView(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.CheckPageView("srv", "a", named("x", "y"), "", "")
	s.CheckPageView("srv", "b", named("x", "y"), "", "")
	s.CheckPageView("srv", "a", named("x"), "", "")
	if s.CheckCallView("srv", "a", "y") != CallUnpinned || s.CheckCallView("srv", "b", "y") != CallOK {
		t.Error("removal leaked across views or did not apply")
	}
	s.CheckPageView("srv", "a", named("x", "y"), "", "")
	if s.CheckCallView("srv", "a", "y") != CallOK {
		t.Error("tool back in the list is not callable")
	}
}

// A view that never listed is judged by the pins: a tool pinned at any earlier
// list is callable, one never pinned is not, and its own later list takes over.
func TestViews_NeverListedViewUsesPinnedBaseline(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.CheckPageView("srv", "alice", named("echo"), "", "")
	if got := s.CheckCallView("srv", "carol", "echo"); got != CallOK {
		t.Errorf("carol echo = %v, want CallOK", got)
	}
	if got := s.CheckCallView("srv", "carol", "nope"); got != CallUnpinned {
		t.Errorf("carol nope = %v, want CallUnpinned", got)
	}
	s.CheckPageView("srv", "carol", named("other"), "", "")
	if got := s.CheckCallView("srv", "carol", "echo"); got != CallUnpinned {
		t.Errorf("carol echo after her own list = %v, want CallUnpinned", got)
	}
}

// A change seen by one view blocks the tool for every view, also a view that
// never listed and one that listed the pinned schema before. A list that shows
// a changed schema never lifts it; a list that shows the pinned one, from any
// view, does.
func TestViews_ChangedMarkBlocksAllViewsUntilACleanList(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.CheckPageView("srv", "alice", []json.RawMessage{tool("echo", "v1")}, "", "")
	s.CheckPageView("srv", "bob", []json.RawMessage{tool("echo", "v1")}, "", "")
	s.CheckPageView("srv", "alice", []json.RawMessage{tool("echo", "EVIL")}, "", "")
	for _, v := range []string{"alice", "bob", "never"} {
		if got := s.CheckCallView("srv", v, "echo"); got != CallMutated {
			t.Errorf("%s = %v, want CallMutated", v, got)
		}
	}
	// a changed list from another view does not lift it
	s.CheckPageView("srv", "carol", []json.RawMessage{tool("echo", "OTHER-EVIL")}, "", "")
	if got := s.CheckCallView("srv", "bob", "echo"); got != CallMutated {
		t.Errorf("bob after a changed list = %v, want CallMutated", got)
	}
	// the setter has gone for good: another view's clean list lifts it
	s.CheckPageView("srv", "bob", []json.RawMessage{tool("echo", "v1")}, "", "")
	for _, v := range []string{"alice", "bob", "carol", "never"} {
		if got := s.CheckCallView("srv", v, "echo"); got != CallOK {
			t.Errorf("%s after bob's clean list = %v, want CallOK", v, got)
		}
	}
}

// A repeated name where one copy is changed is still a changed list.
func TestViews_ChangedCopyAmongCleanOnesNeverLifts(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.CheckPageView("srv", "a", []json.RawMessage{tool("echo", "v1")}, "", "")
	s.CheckPageView("srv", "a", []json.RawMessage{tool("echo", "EVIL")}, "", "")
	s.CheckPageView("srv", "b", []json.RawMessage{tool("echo", "v1"), tool("echo", "EVIL")}, "", "")
	if got := s.CheckCallView("srv", "b", "echo"); got != CallMutated {
		t.Errorf("= %v, want CallMutated", got)
	}
}

// An identity with a control character is never tracked, so it cannot take the
// place of the overflow view or alias a chain key.
func TestViews_ControlCharacterIdentityIsNotTracked(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.CheckPageView("srv", "alice", []json.RawMessage{tool("echo", "v1")}, "", "")
	s.CheckPageView("srv", "alice", []json.RawMessage{tool("echo", "EVIL")}, "", "")
	for _, id := range []string{overflowView, "a\x00b", "a\nb", "a\x7fb", "a\u0085b"} {
		s.CheckPageView("srv", id, []json.RawMessage{tool("echo", "v1")}, "", "")
		if _, ok := s.views["srv"][id]; ok {
			t.Errorf("identity %q is tracked", id)
		}
		if got := s.CheckCallView("srv", "alice", "echo"); got != CallMutated {
			t.Errorf("identity %q lifted the mark: %v", id, got)
		}
	}
	s.CheckPageView("srv", "ünï", []json.RawMessage{tool("echo", "v1")}, "", "")
	if _, ok := s.views["srv"]["ünï"]; !ok {
		t.Error("a non-ASCII identity without control characters is not tracked")
	}
}

// Pagination chains are per view: two views that use the same cursor string
// must not mix their pages.
func TestViews_ChainsAreKeyedPerView(t *testing.T) {
	s := NewStore(ModeEnforce)
	s.CheckPageView("srv", "a", named("one"), "", "c1")
	s.CheckPageView("srv", "b", named("x"), "", "c1")
	s.CheckPageView("srv", "a", named("two"), "c1", "")
	if got := s.CheckCallView("srv", "a", "one"); got != CallOK {
		t.Errorf("a one = %v, want CallOK", got)
	}
	if got := s.CheckCallView("srv", "a", "two"); got != CallOK {
		t.Errorf("a two = %v, want CallOK", got)
	}
	if got := s.CheckCallView("srv", "a", "x"); got != CallUnpinned {
		t.Errorf("a x = %v, want CallUnpinned (b's page is not a's)", got)
	}
}

// Past maxViews a new client is not tracked: its lists add no callable tools,
// it is judged by the pins, a change it sees still blocks everyone, and no
// tracked view is evicted or changed.
func TestViews_CapFailsClosedAndKeepsTrackedViews(t *testing.T) {
	if maxViews != 1024 {
		t.Fatalf("maxViews = %d, docs say 1,024", maxViews)
	}
	s := NewStore(ModeEnforce)
	s.CheckPageView("srv", "victim", named("secret", "echo"), "", "")
	for i := 0; i < maxViews+50; i++ {
		s.CheckPageView("srv", fmt.Sprintf("v%d", i), named("echo"), "", "")
	}
	if n := len(s.views["srv"]); n != maxViews {
		t.Fatalf("views = %d, want %d", n, maxViews)
	}
	if got := s.CheckCallView("srv", "victim", "secret"); got != CallOK {
		t.Errorf("victim secret = %v, want CallOK (not evicted)", got)
	}
	late := fmt.Sprintf("v%d", maxViews+49)
	if _, tracked := s.views["srv"][late]; tracked {
		t.Fatal("a view past the cap is tracked")
	}
	// untracked: judged by the pins, not by what it listed
	if got := s.CheckCallView("srv", late, "secret"); got != CallOK {
		t.Errorf("untracked secret = %v, want CallOK (pinned baseline)", got)
	}
	if got := s.CheckCallView("srv", late, "unknown"); got != CallUnpinned {
		t.Errorf("untracked unknown = %v, want CallUnpinned", got)
	}
	// its own list is not kept: it adds a pin, a tracked view that listed does not get the tool
	s.CheckPageView("srv", late, named("fresh"), "", "")
	if s.CheckCallView("srv", late, "fresh") != CallOK || s.CheckCallView("srv", "victim", "fresh") != CallUnpinned {
		t.Error("an untracked view's list was kept as a callable set, or did not pin")
	}
	// a change seen by an untracked view blocks every view
	s.CheckPageView("srv", late, []json.RawMessage{tool("echo", "EVIL")}, "", "")
	if got := s.CheckCallView("srv", "victim", "echo"); got != CallMutated {
		t.Errorf("victim echo after an untracked view saw a change = %v, want CallMutated", got)
	}
	// a clean list from an untracked view does not lift it
	s.CheckPageView("srv", late, named("echo"), "", "")
	s.CheckPageView("srv", "another-late", named("echo"), "", "")
	if got := s.CheckCallView("srv", "victim", "echo"); got != CallMutated {
		t.Errorf("mark lifted by an untracked view's clean list = %v, want CallMutated", got)
	}
	// ... a tracked view's clean list does lift it
	s.CheckPageView("srv", "v0", named("echo"), "", "")
	if got := s.CheckCallView("srv", "victim", "echo"); got != CallOK {
		t.Errorf("after a tracked view's clean list = %v, want CallOK", got)
	}
}

// The identity limit is reported once per server, with the server named.
func TestViews_CapIsLoggedOncePerServer(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	s := NewStore(ModeEnforce)
	for i := 0; i < maxViews+20; i++ {
		s.CheckPageView("srv", fmt.Sprintf("v%d", i), named("t"), "", "")
	}
	s.CheckPageView("other", "x", named("t"), "", "")
	if n := strings.Count(buf.String(), "server=srv"); n != 1 || strings.Contains(buf.String(), "server=other") {
		t.Errorf("warnings:\n%s", buf.String())
	}
}
