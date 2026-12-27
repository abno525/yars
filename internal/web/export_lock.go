package web

import (
	"context"
	"sync"

	"github.com/abno525/yars/internal/export"
)

// sendKey is a finding at a service: the address with its project or space, not
// the destination, as two destinations of one Jira project find the same issue
// by its label.
type sendKey struct{ service, target, eng, finding string }

// sendLocks lets one send at a time deal with a finding at a service: what it
// became there is looked up before the send and stored after it, and a second send
// in between would make another page or issue. It is held for the one finding,
// not for the whole send.
type sendLocks struct {
	mu   sync.Mutex
	held map[sendKey]chan struct{} // closed when the finding is free again
}

// take waits until no other send has the finding, at most until ctx ends: ok is
// false then.
func (l *sendLocks) take(ctx context.Context, ex export.Exporter, eng, finding string) (release func(), ok bool) {
	k := sendKey{ex.Type, ex.Target(), eng, finding}
	for {
		l.mu.Lock()
		busy, taken := l.held[k]
		if !taken {
			if l.held == nil {
				l.held = map[sendKey]chan struct{}{}
			}
			free := make(chan struct{})
			l.held[k] = free
			l.mu.Unlock()
			return func() {
				l.mu.Lock()
				delete(l.held, k)
				l.mu.Unlock()
				close(free)
			}, true
		}
		l.mu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
			return nil, false
		}
	}
}
