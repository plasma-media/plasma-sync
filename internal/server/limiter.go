package server

import (
	"sync"
	"time"
)

// tokenLimiter enforces the §3.4 per-token budget:
// RequestsPerSecondPerToken in a sliding one-second window and
// ConcurrentConnectionsPerToken in-flight requests. In-flight is counted per
// request, so a long poll holds one slot for its whole wait and a
// cancellation frees the slot as soon as the handler returns. The budget is
// keyed by device: S4 issues exactly one token per device, and a re-issued
// token must not double the budget.
type tokenLimiter struct {
	mu         sync.Mutex
	ticks      map[string][]time.Time
	inflight   map[string]int
	perSecond  int
	concurrent int
}

func newTokenLimiter(limits Limits) *tokenLimiter {
	return &tokenLimiter{
		ticks:      map[string][]time.Time{},
		inflight:   map[string]int{},
		perSecond:  limits.RequestsPerSecondPerToken,
		concurrent: limits.ConcurrentConnectionsPerToken,
	}
}

// allow admits one request of a device. A rejected request learns how long
// to wait; an admitted request must be released exactly once.
func (t *tokenLimiter) allow(device string, now time.Time) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.concurrent > 0 && t.inflight[device] >= t.concurrent {
		// A slot frees as soon as an in-flight request ends.
		return time.Second, false
	}
	if t.perSecond > 0 {
		kept := make([]time.Time, 0, len(t.ticks[device]))
		for _, tick := range t.ticks[device] {
			if now.Sub(tick) < time.Second {
				kept = append(kept, tick)
			}
		}
		if len(kept) >= t.perSecond {
			t.ticks[device] = kept
			retry := kept[0].Add(time.Second).Sub(now)
			if retry < time.Second {
				retry = time.Second
			}
			return retry, false
		}
		t.ticks[device] = append(kept, now)
	}
	t.inflight[device]++
	return 0, true
}

func (t *tokenLimiter) release(device string) {
	t.mu.Lock()
	t.inflight[device]--
	t.mu.Unlock()
}
