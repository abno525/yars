package store

import "sync"

// Change reports a database write confined to one finding or to one
// engagement's team board. A finding's: its engagement's change counter is
// Seq after the write, and Kind is ChangeChat (only the chat changed) or
// ChangeState (workflow state, possibly with events). The board's is
// ChangeBoard.
type Change struct {
	Eng, Fid, Kind string
	Seq            int64
}

const (
	ChangeChat  = "chat"
	ChangeState = "state"
	// ChangeContent: a commit by YARS changed the finding's file. It does
	// not move the engagement's change counter (Seq is 0); the new HEAD
	// tells readers of the repo.
	ChangeContent = "content"
	// ChangeCheck: a check run of the finding started, progressed or ended,
	// or a violation was dismissed. Seq is 0.
	ChangeCheck = "check"
	// ChangeBoard: a write on the engagement's team board (a lead, its state,
	// severity, text or thread). Fid is "" and Seq 0: the board moves no
	// change counter.
	ChangeBoard = "board"
)

// subscribers are who is told of changes (OnChange) and of domain events
// (OnEvent); mu is never held while one is told.
type subscribers struct {
	mu      sync.RWMutex
	changes []func(Change)
	events  []func(Event)
}

func (b *subscribers) onChange(fn func(Change)) {
	b.mu.Lock()
	b.changes = append(b.changes, fn)
	b.mu.Unlock()
}

func (b *subscribers) onEvent(fn func(Event)) {
	b.mu.Lock()
	b.events = append(b.events, fn)
	b.mu.Unlock()
}

func (b *subscribers) changeFns() []func(Change) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.changes
}

func (b *subscribers) eventFns() []func(Event) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.events
}

// OnChange registers fn to be told about every database write confined to
// one finding (chat, workflow state) or to a team board, after it committed.
func (s *Store) OnChange(fn func(Change)) { s.subs.onChange(fn) }

func (s *Store) notify(c Change) {
	for _, fn := range s.subs.changeFns() {
		fn(c)
	}
}
