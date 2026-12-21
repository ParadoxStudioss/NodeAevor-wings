// Package stage17lease provides the process-local admission fence for Minecraft
// maintenance. A fence is not a durable lease or permission to mutate a volume.
package stage17lease

import (
	"errors"
	"regexp"
	"sync"
)

var ErrBusy = errors.New("server maintenance admission is blocked")
var attemptPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

// Gate admits ordinary operations concurrently, but an exclusive owner is
// admitted only after every tracked operation has completed. It is zero-value safe.
// A released owner token can never release another generation of the gate.
type Gate struct {
	mu      sync.Mutex
	readers uint64
	owner   *Ticket
}

type Ticket struct {
	gate    *Gate
	attempt string
}

func (g *Gate) Enter() (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.owner != nil {
		return nil, ErrBusy
	}
	g.readers++
	var once sync.Once
	return func() { once.Do(func() { g.mu.Lock(); defer g.mu.Unlock(); g.readers-- }) }, nil
}

func (g *Gate) Acquire(attempt string) (*Ticket, error) {
	if !attemptPattern.MatchString(attempt) {
		return nil, errors.New("invalid maintenance attempt")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.owner != nil || g.readers != 0 {
		return nil, ErrBusy
	}
	t := &Ticket{gate: g, attempt: attempt}
	g.owner = t
	return t, nil
}

func (g *Gate) Held() bool        { g.mu.Lock(); defer g.mu.Unlock(); return g.owner != nil }
func (t *Ticket) Attempt() string { return t.attempt }
func (t *Ticket) Release() bool {
	if t == nil || t.gate == nil {
		return false
	}
	g := t.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.owner != t {
		return false
	}
	g.owner = nil
	return true
}
