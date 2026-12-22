package breaker

import (
	"testing"
	"time"
)

// fakeClock lets tests advance time deterministically.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestBreaker(cfg Config) (*Breaker, *fakeClock) {
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	b := New(cfg)
	b.now = clk.now
	return b, clk
}

func TestBreaker_OpensAtThreshold(t *testing.T) {
	b, _ := newTestBreaker(Config{FailureThreshold: 3, Cooldown: 30 * time.Second})

	for i := 0; i < 2; i++ {
		if tripped := b.RecordFailure(); tripped {
			t.Fatalf("tripped after %d failures, threshold is 3", i+1)
		}
		if !b.Allow() {
			t.Fatalf("should still allow after %d failures", i+1)
		}
	}
	if tripped := b.RecordFailure(); !tripped {
		t.Fatal("third failure should trip the breaker")
	}
	if b.State() != StateOpen {
		t.Fatalf("state = %v, want open", b.State())
	}
	if b.Allow() {
		t.Fatal("open breaker must not allow requests")
	}
}

func TestBreaker_SuccessResetsStreak(t *testing.T) {
	b, _ := newTestBreaker(Config{FailureThreshold: 3})
	b.RecordFailure()
	b.RecordFailure()
	b.RecordSuccess()
	b.RecordFailure()
	b.RecordFailure()
	if b.State() != StateClosed {
		t.Fatal("non-consecutive failures must not open the breaker")
	}
}

func TestBreaker_HalfOpenAfterCooldown(t *testing.T) {
	b, clk := newTestBreaker(Config{FailureThreshold: 1, Cooldown: 30 * time.Second, HalfOpenMax: 1})
	b.RecordFailure()

	clk.advance(29 * time.Second)
	if b.Allow() {
		t.Fatal("breaker must stay open before cooldown elapses")
	}
	clk.advance(2 * time.Second)
	if !b.Allow() {
		t.Fatal("first request after cooldown should be admitted as a probe")
	}
	if b.State() != StateHalfOpen {
		t.Fatalf("state = %v, want half-open", b.State())
	}
	// Only HalfOpenMax probes are admitted concurrently.
	if b.Allow() {
		t.Fatal("second concurrent probe must be rejected (half_open_max=1)")
	}
}

func TestBreaker_ProbeSuccessCloses(t *testing.T) {
	b, clk := newTestBreaker(Config{FailureThreshold: 1, Cooldown: time.Second})
	b.RecordFailure()
	clk.advance(2 * time.Second)
	if !b.Allow() {
		t.Fatal("probe should be admitted")
	}
	b.RecordSuccess()
	if b.State() != StateClosed {
		t.Fatalf("state = %v, want closed after successful probe", b.State())
	}
	if !b.Allow() {
		t.Fatal("closed breaker must allow")
	}
}

func TestBreaker_ProbeFailureReopens(t *testing.T) {
	b, clk := newTestBreaker(Config{FailureThreshold: 1, Cooldown: 10 * time.Second})
	b.RecordFailure()
	clk.advance(11 * time.Second)
	b.Allow() // half-open probe
	if tripped := b.RecordFailure(); !tripped {
		t.Fatal("failed probe should report a trip")
	}
	if b.State() != StateOpen {
		t.Fatalf("state = %v, want open after failed probe", b.State())
	}
	// Cooldown restarts from the failed probe.
	clk.advance(9 * time.Second)
	if b.Allow() {
		t.Fatal("cooldown must restart after a failed probe")
	}
	clk.advance(2 * time.Second)
	if !b.Allow() {
		t.Fatal("next probe should be admitted after the restarted cooldown")
	}
}

func TestManager_Disabled(t *testing.T) {
	if m := NewManager(Config{}, false); m.Get("any") != nil {
		t.Fatal("disabled manager must return nil breakers")
	}
	var nilM *Manager
	if nilM.Get("any") != nil {
		t.Fatal("nil manager must return nil breakers")
	}
}

func TestManager_PerServerIsolation(t *testing.T) {
	m := NewManager(Config{FailureThreshold: 1}, true)
	m.Get("a").RecordFailure()
	if m.Get("a").State() != StateOpen {
		t.Fatal("server a should be open")
	}
	if m.Get("b").State() != StateClosed {
		t.Fatal("server b must be unaffected by server a's failures")
	}
	first, second := m.Get("a"), m.Get("a")
	if first != second {
		t.Fatal("Get must return the same breaker for the same server")
	}
}

func TestConfigDefaults(t *testing.T) {
	c := Config{}.withDefaults()
	if c.FailureThreshold != 5 || c.Cooldown != 30*time.Second || c.HalfOpenMax != 1 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

// A late success clears the failure count of a closed breaker and leaves an
// open or half-open one as it is.
func TestRecordLateSuccess(t *testing.T) {
	b := New(Config{FailureThreshold: 2, Cooldown: time.Minute})
	b.RecordFailure()
	b.RecordLateSuccess()
	if b.RecordFailure() || b.State() != StateClosed {
		t.Fatal("a late success must clear the failure count of a closed breaker")
	}
	if !b.RecordFailure() || b.State() != StateOpen {
		t.Fatal("two failures in a row must open the breaker")
	}
	b.RecordLateSuccess()
	if b.State() != StateOpen || b.Allow() {
		t.Fatal("a late success must not close an open breaker")
	}
}

// Trip opens the breaker from any state and restarts the cooldown.
func TestTrip(t *testing.T) {
	b := New(Config{FailureThreshold: 5, Cooldown: time.Minute})
	if !b.Trip() || b.State() != StateOpen || b.Allow() {
		t.Fatal("Trip must open a closed breaker")
	}
	if b.Trip() {
		t.Fatal("Trip on an open breaker is not a new trip")
	}
}

// A probe that ends with no verdict gives its slot back, so the next request
// can probe. Only the probe's own ticket does: a request admitted while the
// breaker was closed, or a probe of an earlier half-open round, frees nothing.
func TestReleaseFreesHalfOpenProbeSlot(t *testing.T) {
	now := time.Unix(0, 0)
	b := New(Config{FailureThreshold: 2, Cooldown: time.Second, HalfOpenMax: 1})
	b.now = func() time.Time { return now }
	okClosed, closedTicket := b.Admit()
	if !okClosed || closedTicket.id != 0 {
		t.Fatal("a closed breaker admits a non-probe")
	}
	b.RecordFailure()
	b.RecordFailure()
	now = now.Add(2 * time.Second)
	ok, probe := b.Admit()
	if !ok || probe.id == 0 {
		t.Fatal("want the first request after the cooldown to be the probe")
	}
	if ok2, _ := b.Admit(); ok2 {
		t.Fatal("a second probe was admitted")
	}
	b.Release(closedTicket) // admitted while closed: must not free the probe's slot
	if ok3, _ := b.Admit(); ok3 {
		t.Fatal("a request admitted while closed released the probe slot")
	}
	b.Release(probe)
	ok4, probe2 := b.Admit()
	if !ok4 || probe2.id == 0 {
		t.Fatal("slot not released")
	}
	b.Release(probe) // stale ticket of the same round: slot already given back once
	b.Release(probe)
	if ok5, _ := b.Admit(); ok5 {
		t.Fatal("a repeated Release freed the next probe's slot")
	}
	// The probe fails, the breaker opens and half-opens again: the old probe's
	// ticket belongs to an earlier round.
	b.RecordFailure()
	now = now.Add(2 * time.Second)
	ok6, probe3 := b.Admit()
	if !ok6 || probe3.id == 0 {
		t.Fatal("no probe in the new round")
	}
	b.Release(probe2)
	if ok7, _ := b.Admit(); ok7 {
		t.Fatal("a ticket of an earlier round freed this round's slot")
	}
	b.Release(probe3)
	if ok8, _ := b.Admit(); !ok8 {
		t.Fatal("own ticket did not release")
	}
}

// ReportedState reads an expired cooldown as half-open without moving the
// breaker: State stays open and the next Admit still takes the probe (#286).
func TestBreaker_ReportedStateAfterIdleCooldown(t *testing.T) {
	b, clk := newTestBreaker(Config{FailureThreshold: 1, Cooldown: 30 * time.Second, HalfOpenMax: 1})
	if got := b.ReportedState(); got != StateClosed {
		t.Fatalf("fresh breaker reports %v, want closed", got)
	}
	b.RecordFailure()
	if got := b.ReportedState(); got != StateOpen {
		t.Fatalf("tripped breaker reports %v, want open", got)
	}
	clk.advance(29 * time.Second)
	if got := b.ReportedState(); got != StateOpen {
		t.Fatalf("before the cooldown ends it reports %v, want open", got)
	}
	clk.advance(time.Second)
	for i := 0; i < 3; i++ {
		if got := b.ReportedState(); got != StateHalfOpen {
			t.Fatalf("after the cooldown it reports %v, want half-open", got)
		}
	}
	if got := b.State(); got != StateOpen {
		t.Fatalf("reading the state changed the breaker to %v", got)
	}
	if ok, tk := b.Admit(); !ok || tk.id == 0 {
		t.Fatalf("next request should be admitted as the probe, got ok=%v ticket=%+v", ok, tk)
	}
	if ok, _ := b.Admit(); ok {
		t.Fatalf("a second request must wait for the probe")
	}
}
