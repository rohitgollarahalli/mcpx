// Package breaker implements a classic three-state circuit breaker per
// backend server. When a backend fails repeatedly the breaker opens and the
// gateway fails fast with 503 instead of queueing requests against a dead
// upstream; after a cooldown a limited number of probes test recovery.
package breaker

import (
	"sync"
	"time"
)

type State int

const (
	StateClosed State = iota
	StateOpen
	StateHalfOpen
)

func (s State) String() string {
	switch s {
	case StateOpen:
		return "open"
	case StateHalfOpen:
		return "half-open"
	default:
		return "closed"
	}
}

// Config tunes a breaker. Zero values are replaced with defaults.
type Config struct {
	FailureThreshold int           // consecutive failures that open the breaker (default 5)
	Cooldown         time.Duration // open -> half-open delay (default 30s)
	HalfOpenMax      int           // concurrent probes admitted in half-open (default 1)
}

func (c Config) withDefaults() Config {
	if c.FailureThreshold <= 0 {
		c.FailureThreshold = 5
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 30 * time.Second
	}
	if c.HalfOpenMax <= 0 {
		c.HalfOpenMax = 1
	}
	return c
}

type Breaker struct {
	mu       sync.Mutex
	cfg      Config
	state    State
	failures int                 // consecutive failures while closed
	openedAt time.Time           // when the breaker last opened
	probes   map[uint64]struct{} // in-flight probes while half-open, by ticket id
	nextID   uint64
	now      func() time.Time
}

func New(cfg Config) *Breaker {
	return &Breaker{cfg: cfg.withDefaults(), now: time.Now}
}

// Ticket says what Admit let a request do. A request admitted as a probe of a
// half-open breaker holds one of its probe slots until it ends.
type Ticket struct{ id uint64 }

// Probe reports whether the request holds a probe slot.

// Allow reports whether a request may proceed. See Admit.
func (b *Breaker) Allow() bool {
	ok, _ := b.Admit()
	return ok
}

// Admit is Allow that also returns the request's Ticket. While open it
// refuses until the cooldown elapses, then goes half-open and admits up to
// HalfOpenMax concurrent probes, each with a ticket that Release accepts.
func (b *Breaker) Admit() (bool, Ticket) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case StateClosed:
		return true, Ticket{}
	case StateOpen:
		if b.now().Sub(b.openedAt) < b.cfg.Cooldown {
			return false, Ticket{}
		}
		b.state = StateHalfOpen
		b.probes = nil
		return true, b.newProbe()
	default: // StateHalfOpen
		if len(b.probes) >= b.cfg.HalfOpenMax {
			return false, Ticket{}
		}
		return true, b.newProbe()
	}
}

func (b *Breaker) newProbe() Ticket {
	b.nextID++
	if b.probes == nil {
		b.probes = map[uint64]struct{}{}
	}
	b.probes[b.nextID] = struct{}{}
	return Ticket{b.nextID}
}

// Release gives back the probe slot held by t, for a request that ended with
// no verdict on the backend (the client left, or the request failed before it
// reached the backend). Without it a half-open breaker whose only probe ended
// that way would admit no other probe, ever. A ticket frees its slot once, and
// only while the round it was issued in is still going: a request admitted
// while closed, a repeated Release and a probe of an earlier half-open round
// free nothing.
func (b *Breaker) Release(t Ticket) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if t.id != 0 && b.state == StateHalfOpen {
		delete(b.probes, t.id)
	}
}

// RecordSuccess closes the breaker (from half-open) or resets the failure
// streak (while closed).
func (b *Breaker) RecordSuccess() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.state = StateClosed
	b.failures = 0
	b.probes = nil
}

// RecordFailure counts a failure and reports whether this call tripped the
// breaker open (for logging/metrics on the transition).
func (b *Breaker) RecordFailure() (tripped bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case StateHalfOpen:
		// Failed probe: reopen and restart the cooldown.
		b.state = StateOpen
		b.openedAt = b.now()
		b.probes = nil
		return true
	case StateClosed:
		b.failures++
		if b.failures >= b.cfg.FailureThreshold {
			b.state = StateOpen
			b.openedAt = b.now()
			return true
		}
	}
	return false
}

// RecordLateSuccess is RecordSuccess for a success that is reported some time
// after the request was let through, such as a reply whose body has only now
// been read to its end. It resets the failure count of a closed breaker and
// does nothing else: a breaker that has opened or gone half-open since then
// is not closed by news that old.
func (b *Breaker) RecordLateSuccess() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == StateClosed {
		b.failures = 0
	}
}

// Trip opens the breaker at once and restarts the cooldown, whatever the
// failure count. It is for a half-open probe that was already recorded as a
// success and then failed after all. It reports whether the breaker was not
// open before.
func (b *Breaker) Trip() (tripped bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tripped = b.state != StateOpen
	b.state = StateOpen
	b.openedAt = b.now()
	b.probes = nil
	b.failures = 0
	return tripped
}

func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// ReportedState is the state a metrics scrape should show: an open breaker
// whose cooldown has passed reads as half-open, since the next request is
// admitted as a probe. Unlike Admit it never changes the breaker.
func (b *Breaker) ReportedState() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == StateOpen && b.now().Sub(b.openedAt) >= b.cfg.Cooldown {
		return StateHalfOpen
	}
	return b.state
}

// Manager hands out one breaker per backend server. A nil or disabled
// manager returns nil breakers, which callers treat as "always allow".
type Manager struct {
	mu      sync.Mutex
	cfg     Config
	enabled bool
	m       map[string]*Breaker
}

func NewManager(cfg Config, enabled bool) *Manager {
	return &Manager{cfg: cfg.withDefaults(), enabled: enabled, m: make(map[string]*Breaker)}
}

// Enabled reports whether the manager hands out live breakers.
func (m *Manager) Enabled() bool { return m != nil && m.enabled }

// Get returns the breaker for a server, creating it on first use. Returns
// nil when the manager is nil or disabled.
func (m *Manager) Get(server string) *Breaker {
	if m == nil || !m.enabled {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.m[server]
	if !ok {
		b = New(m.cfg)
		m.m[server] = b
	}
	return b
}
