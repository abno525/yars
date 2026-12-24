package store

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LockMain takes the main repo's lock; call the result to release it. Never
// take an engagement's lock while holding it (the order is engagement, then
// main).
func (s *Store) LockMain() (unlock func()) {
	s.locks.main.Lock()
	return s.locks.main.Unlock
}

// LockEngagement takes an engagement repo's lock; call the result to release
// it.
func (s *Store) LockEngagement(id string) (unlock func()) {
	l := s.engLock(id)
	l.Lock()
	return l.Unlock
}

// LockEngagementContext is LockEngagement for a caller that may go away: the
// wait ends with ctx, and the error is then ctx's.
func (s *Store) LockEngagementContext(ctx context.Context, id string) (unlock func(), err error) {
	l := s.engLock(id)
	if err := l.LockContext(ctx); err != nil {
		return nil, err
	}
	return l.Unlock, nil
}

// lockTwo takes two engagements' locks in the order of their IDs: two moves in
// opposite directions would wait for each other for ever. Nothing else takes
// two.
func (s *Store) lockTwo(a, b string) (unlock func()) {
	first := s.LockEngagement(min(a, b))
	second := s.LockEngagement(max(a, b))
	return func() { second(); first() }
}

// defaultLockWarn is how long a wait for a repository's lock may take before
// it is logged as a warning.
const defaultLockWarn = 5 * time.Second

// repoLocks are the repositories' locks, which serialize the git work: one
// per engagement repo (made on first use) and the main repo's. Database-only
// writes (chat, transitions, reviewers) take none; SQLite serializes them.
type repoLocks struct {
	mu   sync.Mutex // eng only
	eng  map[string]*repoLock
	main repoLock
	warn time.Duration       // the wait that is logged as a warning (0 = defaultLockWarn)
	log  func() *slog.Logger // the store's logger, read at each warning; nil writes none
	// links caches the main repo's gitlinks, valid while the main HEAD is
	// linksAt; read and written under main only
	links   map[string]string
	linksAt string
}

// engagement returns the lock of an engagement's repo.
func (l *repoLocks) engagement(id string) *repoLock {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.eng == nil {
		l.eng = map[string]*repoLock{}
	}
	r, ok := l.eng[id]
	if !ok {
		r = &repoLock{set: l, eng: id}
		l.eng[id] = r
	}
	return r
}

// states lists the locks that are held or waited for at now: the main repo's
// first, then the engagements' by ID.
func (l *repoLocks) states(now time.Time) []LockState {
	var out []LockState
	if st, ok := l.main.state(now); ok {
		out = append(out, st)
	}
	l.mu.Lock()
	locks := make([]*repoLock, 0, len(l.eng))
	for _, r := range l.eng {
		locks = append(locks, r)
	}
	l.mu.Unlock()
	var engs []LockState
	for _, r := range locks {
		if st, ok := r.state(now); ok {
			engs = append(engs, st)
		}
	}
	slices.SortFunc(engs, func(a, b LockState) int { return strings.Compare(a.Eng, b.Eng) })
	return append(out, engs...)
}

// warnAfter is the wait for a repository's lock that is logged.
func (l *repoLocks) warnAfter() time.Duration {
	if l.warn > 0 {
		return l.warn
	}
	return defaultLockWarn
}

// repoLock is a repository's lock: a mutex that knows since when it is held
// and how many wait for it (LockStates), and logs a wait over the store's
// threshold once the lock is taken. The zero value is an unlocked lock that
// logs nothing (set nil).
type repoLock struct {
	mu      sync.Mutex
	set     *repoLocks // whose threshold and logger a long wait uses; nil: none
	eng     string     // "" is the main repo
	waiting atomic.Int32
	since   atomic.Int64 // when it was taken (Unix nanoseconds); 0 while free
}

// Lock takes the lock. A lock that is free costs no clock read for the wait.
func (l *repoLock) Lock() {
	if l.mu.TryLock() {
		l.since.Store(time.Now().UnixNano())
		return
	}
	start := time.Now()
	l.waiting.Add(1)
	l.mu.Lock()
	l.waiting.Add(-1)
	now := time.Now()
	l.since.Store(now.UnixNano())
	l.logWait(now.Sub(start))
}

// logWait logs a wait over the store's threshold.
func (l *repoLock) logWait(wait time.Duration) {
	if l.set == nil || l.set.log == nil || wait < l.set.warnAfter() {
		return
	}
	if l.eng == "" {
		l.set.log().Warn("lock: a long wait for a repository's lock", "repo", "main", "ms", wait.Milliseconds())
	} else {
		l.set.log().Warn("lock: a long wait for a repository's lock", "eng", l.eng, "ms", wait.Milliseconds())
	}
}

// lockPoll is how often LockContext tries again: a mutex has no wait that
// ends with a context.
const lockPoll = 10 * time.Millisecond

// LockContext takes the lock unless ctx ends first.
func (l *repoLock) LockContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.TryLock() {
		return nil
	}
	start := time.Now()
	l.waiting.Add(1)
	defer l.waiting.Add(-1)
	tick := time.NewTicker(lockPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if l.TryLock() {
			l.logWait(time.Since(start))
			return nil
		}
	}
}

// TryLock takes the lock when it is free and reports whether it did.
func (l *repoLock) TryLock() bool {
	if !l.mu.TryLock() {
		return false
	}
	l.since.Store(time.Now().UnixNano())
	return true
}

// Unlock releases the lock.
func (l *repoLock) Unlock() {
	l.since.Store(0)
	l.mu.Unlock()
}

// state is the lock as LockStates reports it; ok is false while it is free
// and nobody waits.
func (l *repoLock) state(now time.Time) (LockState, bool) {
	since, waiting := l.since.Load(), int(l.waiting.Load())
	if since == 0 && waiting == 0 {
		return LockState{}, false
	}
	st := LockState{Eng: l.eng, Waiting: waiting}
	if since != 0 {
		st.Held = max(now.Sub(time.Unix(0, since)), time.Nanosecond)
	}
	return st, true
}

// LockState is a repository's lock that is held or waited for: Eng is the
// engagement ("" is the main repo), Held how long it has been held (0: taken
// by nobody at the moment it was read) and Waiting how many wait for it.
type LockState struct {
	Eng     string
	Held    time.Duration
	Waiting int
}

// LockStates lists the repository locks that are held or waited for now: the
// main repo's first, then the engagements' by ID. A waiter that never gets
// its lock writes no log line, so the count here is the sign of a stuck one.
func (s *Store) LockStates() []LockState { return s.locks.states(time.Now()) }

// engLock returns the lock of an engagement's repo.
func (s *Store) engLock(id string) *repoLock { return s.locks.engagement(id) }

// lockNew takes the locks for creating engagement id: its own repo's and
// the main repo's (which records it).
func (s *Store) lockNew(id string) (unlock func()) {
	l := s.engLock(id)
	l.Lock()
	s.locks.main.Lock()
	return func() { s.locks.main.Unlock(); l.Unlock() }
}
