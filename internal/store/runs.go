package store

import (
	"context"
	"sync"
)

// checkRunner is this server's check runs and fixes with AI.
type checkRunner struct {
	// start makes starting a check or a fix one at a time; it is held across
	// the start's database writes, so never taken inside a transaction (the
	// Require Check gate reads runs only)
	start sync.Mutex
	runs  runTable
	queue checkQueue
	wg    sync.WaitGroup // every run and fix not yet ended, the queued ones too
	fixes fixContext
}

// pendingRun marks a check as starting in the run table before its run
// exists.
const pendingRun = 0

// fixRun marks a fix in the run table (a check has its run's id there).
const fixRun = -1

// runTable is the check or fix each finding has in this server, by checkKey,
// and how it is cancelled (CancelRun). mu is held only to read or change
// them, never across a database call or a git process.
type runTable struct {
	mu    sync.Mutex
	ids   map[string]int64 // a run's id, pendingRun or fixRun
	stops map[string]*runStop
}

// get is key's run and its stop, read together; the stop is nil while the
// run starts.
func (r *runTable) get(key string) (id int64, stop *runStop, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok = r.ids[key]
	return id, r.stops[key], ok
}

// set records id as key's run.
func (r *runTable) set(key string, id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ids == nil {
		r.ids = map[string]int64{}
	}
	r.ids[key] = id
}

// forget removes key's run and ends its stop.
func (r *runTable) forget(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.ids, key)
	if st := r.stops[key]; st != nil {
		delete(r.stops, key)
		st.cancel(nil) // frees the context; a cause set before stays
		close(st.done)
	}
}

// newStop makes the context of the run that key's finding now has, under
// parent, and keeps it until forget.
func (r *runTable) newStop(key string, parent context.Context) *runStop {
	ctx, cancel := context.WithCancelCause(parent)
	st := &runStop{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stops == nil {
		r.stops = map[string]*runStop{}
	}
	r.stops[key] = st
	return st
}

// holds reports whether key's run is id, or a start of key is under way.
func (r *runTable) holds(key string, id int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.ids[key]
	return ok && (v == id || v == pendingRun)
}

// fixes is how many fixes run.
func (r *runTable) fixes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, id := range r.ids {
		if id == fixRun {
			n++
		}
	}
	return n
}

// fixContext is the context every Fix with AI runs under, made on first use.
type fixContext struct {
	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
}

func (f *fixContext) get() context.Context {
	f.once.Do(func() { f.ctx, f.cancel = context.WithCancel(context.Background()) })
	return f.ctx
}

// stop cancels the context, also for the fixes that start later.
func (f *fixContext) stop() {
	f.get()
	f.cancel()
}
