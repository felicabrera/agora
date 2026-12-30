package cedula

import (
	"sync"
	"time"
)

// limiter allows each key a number of attempts per fixed window. The table is
// bounded: when it is full of live windows, a new key is refused.
type limiter struct {
	max    int
	window time.Duration
	keys   int

	mu      sync.Mutex
	entries map[string]attempts
}

type attempts struct {
	start time.Time
	count int
}

func newLimiter(perWindow int, window time.Duration, keys int) *limiter {
	return &limiter{max: perWindow, window: window, keys: keys, entries: map[string]attempts{}}
}

// allow counts one attempt and reports whether it is within the limit.
func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if ok && now.Sub(e.start) < l.window {
		if e.count >= l.max {
			return false
		}
		e.count++
		l.entries[key] = e
		return true
	}
	if !ok && len(l.entries) >= l.keys {
		for k, old := range l.entries {
			if now.Sub(old.start) >= l.window {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= l.keys {
			return false
		}
	}
	l.entries[key] = attempts{start: now, count: 1}
	return true
}
