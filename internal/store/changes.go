package store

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

// OnChange registers fn to be told about every database write confined to
// one finding (chat, workflow state) or to a team board, after it committed.
func (s *Store) OnChange(fn func(Change)) {
	s.subsMu.Lock()
	s.subs = append(s.subs, fn)
	s.subsMu.Unlock()
}

func (s *Store) notify(c Change) {
	s.subsMu.RLock()
	subs := s.subs
	s.subsMu.RUnlock()
	for _, fn := range subs {
		fn(c)
	}
}
