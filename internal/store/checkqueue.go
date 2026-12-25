package store

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/rules"
)

// RunQueued is the state a run waiting for a slot is reported in; it is
// stored as running (in progress, for the gate too).
const RunQueued = "queued"

// checkJob is a check run to run: run id on the finding as read when it was
// asked for (ref), one rule only or all, what a retry keeps, by whom, and
// the rules its steps were written for.
type checkJob struct {
	id        int64
	ref       FindingRef
	only      string
	keep      *carried
	by        string
	stepRules []rules.Rule
	rules     string // the rules version it was asked with (its keep is of those)
	bulk      bool   // one of many started with one press (StartCheckOfMany)
	// ctx is the run's own context: CancelRun cancels it, with errCancelled
	// as its cause
	ctx context.Context
}

// checkQueue is the check runs holding a slot (checks.max_running) and the
// ones waiting for one, oldest first. mu is held only to read or change
// them, never across a database call.
type checkQueue struct {
	mu     sync.Mutex
	active int
	// activeBy counts the slots each account's runs hold, and served is the
	// turn (seq) each account last got a slot at: the next free slot goes to
	// the account that holds the fewest, then to the one that waited longest
	// (pumpChecks)
	activeBy map[string]int
	served   map[string]uint64
	seq      uint64
	waiting  []checkJob
	stopped  bool // StopChecks: nothing more starts
}

// add puts j behind the runs waiting already; false once stopped.
func (q *checkQueue) add(j checkJob) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return false
	}
	q.waiting = append(q.waiting, j)
	return true
}

// take gives waiting runs the slots free under limit, in the order of
// fairest, and returns them.
func (q *checkQueue) take(limit int) []checkJob {
	var next []checkJob
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.stopped && q.active < limit && len(q.waiting) > 0 {
		i := q.fairest()
		j := q.waiting[i]
		q.waiting = slices.Delete(q.waiting, i, i+1)
		if q.activeBy == nil {
			q.activeBy, q.served = map[string]int{}, map[string]uint64{}
		}
		q.active++
		q.activeBy[j.by]++
		q.seq++
		q.served[j.by] = q.seq
		next = append(next, j)
	}
	return next
}

// fairest is the index of the waiting run the next slot goes to
// (pumpChecks); one waits, and mu is held.
func (q *checkQueue) fairest() int {
	best := 0
	for i := 1; i < len(q.waiting); i++ {
		a, b := q.waiting[i].by, q.waiting[best].by
		if a == b {
			continue // the older run of the same account
		}
		if q.activeBy[a] < q.activeBy[b] || (q.activeBy[a] == q.activeBy[b] && q.served[a] < q.served[b]) {
			best = i
		}
	}
	return best
}

// release frees one of the slots by's runs hold.
func (q *checkQueue) release(by string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.active--
	if q.activeBy[by]--; q.activeBy[by] <= 0 {
		delete(q.activeBy, by)
	}
}

// waits reports whether run id waits for a slot.
func (q *checkQueue) waits(id int64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.ContainsFunc(q.waiting, func(j checkJob) bool { return j.id == id })
}

// remove takes run id out of the queue; false when it does not wait there.
func (q *checkQueue) remove(id int64) (checkJob, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	i := slices.IndexFunc(q.waiting, func(j checkJob) bool { return j.id == id })
	if i < 0 {
		return checkJob{}, false
	}
	j := q.waiting[i]
	q.waiting = slices.Delete(q.waiting, i, i+1)
	return j, true
}

// stop makes the queue give out no more slots and returns the runs that
// waited, which are no longer in it.
func (q *checkQueue) stop() []checkJob {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stopped = true
	left := q.waiting
	q.waiting = nil
	return left
}

// counts is how many runs hold a slot and how many wait for one.
func (q *checkQueue) counts() (running, queued int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.active, len(q.waiting)
}

// checkLimit is how many check runs run at once (checks.max_running).
func (s *Store) checkLimit() int {
	if n := s.Config().Checks.MaxRunning; n > 0 {
		return n
	}
	return config.DefaultMaxRunning
}

// enqueue puts j behind the runs waiting already; false once the checks
// stopped.
func (s *Store) enqueue(j checkJob) bool { return s.checks.queue.add(j) }

// admit starts what fits once j is queued: j waiting is announced here, j
// starting by pumpChecks. Not queued (the checks stopped), j is dropped.
func (s *Store) admit(j checkJob, queued bool) {
	if !queued {
		s.dropCheck(j, errInterrupted)
		s.checks.wg.Done()
		return
	}
	s.pumpChecks()
	if s.queuedRun(j.id) {
		s.notify(Change{Eng: j.ref.EngID, Fid: j.ref.F.Meta.ID, Kind: ChangeCheck})
	}
}

// pumpChecks starts queued runs while a slot is free. A slot goes to the
// account whose runs hold the fewest slots now, among those to the account
// that got a slot longest ago (never, first), and of that account to its
// oldest queued run: one account's many checks (Check stale) do not keep
// another account's check waiting behind all of them, and an account's own
// checks run in the order they were asked for.
func (s *Store) pumpChecks() {
	for _, j := range s.checks.queue.take(s.checkLimit()) {
		s.notify(Change{Eng: j.ref.EngID, Fid: j.ref.F.Meta.ID, Kind: ChangeCheck})
		go s.runCheck(j)
	}
}

// endCheck frees run j's slot for the next queued run.
func (s *Store) endCheck(j checkJob) {
	s.checks.queue.release(j.by)
	s.pumpChecks()
}

// queuedRun reports whether run id waits for a slot.
func (s *Store) queuedRun(id int64) bool { return s.checks.queue.waits(id) }

// runNow reads run id, RunQueued while it waits for a slot.
func (s *Store) runNow(id int64) (db.CheckRun, error) {
	run, err := s.db.Run(id)
	if err == nil && run.State == db.RunRunning && s.queuedRun(id) {
		run.State = RunQueued
	}
	return run, err
}

// StopChecks drops the queued check runs (the server is stopping): each
// fails as interrupted, as a restart would leave it, and nothing more
// starts. The runs under way go on (WaitChecks).
func (s *Store) StopChecks() {
	for _, j := range s.checks.queue.stop() {
		s.dropCheck(j, errInterrupted)
		s.checks.wg.Done()
	}
}

// WorkState is the background work of the store now: check runs holding a
// slot, check runs waiting for one, and fixes with AI under way.
type WorkState struct {
	ChecksRunning, ChecksQueued, Fixes int
}

// Work is the store's background work now, read from memory (no database
// call: it answers when the database does not).
func (s *Store) Work() WorkState {
	var w WorkState
	w.ChecksRunning, w.ChecksQueued = s.checks.queue.counts()
	w.Fixes = s.checks.runs.fixes()
	return w
}

// errInterrupted is why a run is dropped at a stop.
var errInterrupted = errors.New("interrupted")

// dropCheck ends run j without running it, failed for why. Its log line says
// which it was: interrupted (the server stops), archived (the engagement
// closed while the run waited) or failed (the database did not say whether
// it is open).
func (s *Store) dropCheck(j checkJob, why error) {
	eng, fid := j.ref.EngID, j.ref.F.Meta.ID
	line := s.Log().With("eng", eng, "finding", LogID(fid), "user", j.by)
	switch {
	case errors.Is(why, errInterrupted):
		line.Info("check run dropped", "outcome", "interrupted")
	case errors.Is(why, ErrArchived):
		line.Info("check run dropped", "outcome", "archived")
	default:
		line.Error("check run dropped", "outcome", "failed", "err", why)
	}
	s.failRun(j.id, eng, fid, why.Error())
	s.setRunning(checkKey(eng, fid), 0, true)
	s.notify(Change{Eng: eng, Fid: fid, Kind: ChangeCheck})
}

// failRun ends run id as failed for reason. When that cannot be stored the run
// reads as running until its finding's checks are looked at (CheckStatus).
func (s *Store) failRun(id int64, eng, fid, reason string) {
	if err := s.db.FailRun(id, reason); err != nil {
		s.Log().Error("the end of a check run is not stored", "eng", eng, "finding", LogID(fid), "err", err)
	}
}
