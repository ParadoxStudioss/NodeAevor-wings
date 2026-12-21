package stage06restart

import (
	"sync"
	"time"
)

// Budget tracks restart reservations for a single server until Wings restarts.
type Budget struct {
	mu      sync.Mutex
	history []time.Time
}

func (b *Budget) Reserve(now time.Time, max int, window, cooldown time.Duration) bool {
	if max == 0 {
		return true
	}
	if max < 1 || max > 10 || window < time.Minute || window > 24*time.Hour ||
		cooldown < 0 || cooldown > window || now.IsZero() {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if last := len(b.history) - 1; last >= 0 && (now.Before(b.history[last]) || now.Sub(b.history[last]) < cooldown) {
		return false
	}
	active := 0
	for _, reservation := range b.history {
		if now.Sub(reservation) < window {
			active++
		}
	}
	if active >= max {
		return false
	}
	if len(b.history) == 10 {
		copy(b.history, b.history[1:])
		b.history = b.history[:9]
	}
	b.history = append(b.history, now)
	return true
}
