package server

import (
	"sync"
	"time"
)

// Watcher wakes long polls after dataset mutations. Publish runs only after
// the storage commit succeeded, so a wake never promises an unconfirmed
// revision; handlers re-read the current revision on wake.
type Watcher struct {
	mu   sync.Mutex
	subs map[chan struct{}]struct{}
}

func NewWatcher() *Watcher {
	return &Watcher{subs: map[chan struct{}]struct{}{}}
}

func (w *Watcher) subscribe() chan struct{} {
	ch := make(chan struct{}, 1)
	w.mu.Lock()
	w.subs[ch] = struct{}{}
	w.mu.Unlock()
	return ch
}

func (w *Watcher) unsubscribe(ch chan struct{}) {
	w.mu.Lock()
	delete(w.subs, ch)
	w.mu.Unlock()
}

// Publish wakes every waiting poll without blocking the mutating request.
func (w *Watcher) Publish() {
	w.mu.Lock()
	for ch := range w.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	w.mu.Unlock()
}

// pollers enforces the §3.4 "one long poll per token" limit. The second
// concurrent poll learns how long the active one can still hold the slot.
type pollers struct {
	mu     sync.Mutex
	active map[string]time.Time
}

func newPollers() pollers {
	return pollers{active: map[string]time.Time{}}
}

func (p *pollers) enter(device string, deadline time.Time) (time.Duration, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if until, held := p.active[device]; held && until.After(time.Now()) {
		retry := time.Until(until)
		if retry < time.Second {
			retry = time.Second
		}
		return retry, false
	}
	p.active[device] = deadline
	return 0, true
}

func (p *pollers) leave(device string, deadline time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if until, held := p.active[device]; held && until.Equal(deadline) {
		delete(p.active, device)
	}
}
