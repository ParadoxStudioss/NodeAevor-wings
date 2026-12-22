// Package stage06restart adds an opt-in bounded restart admission policy.
package stage06restart

import (
	"sync"
	"time"
)

type Budget struct {
	mu       sync.Mutex
	attempts []time.Time
}

// Reserve atomically admits a restart. The caller must still use the server's
// existing power/transfer/restore/cutover locks. A reserved but failed attempt
// consumes budget. A zero limit leaves the optional policy disabled.
func (b *Budget) Reserve(now time.Time, max int, window time.Duration, cooldown time.Duration) bool {
	if max == 0 {
		return true
	}
	if max < 1 || max > 10 || window < time.Minute || window > 24*time.Hour || cooldown < 0 || cooldown > window || now.IsZero() {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n := len(b.attempts); n > 0 {
		last := b.attempts[n-1]
		if now.Before(last) || now.Sub(last) < cooldown {
			return false
		}
	}
	i := 0
	for i < len(b.attempts) && now.Sub(b.attempts[i]) >= window {
		i++
	}
	b.attempts = append(b.attempts[:0], b.attempts[i:]...)
	if len(b.attempts) >= max {
		return false
	}
	b.attempts = append(b.attempts, now)
	return true
}
