package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

// notMovedYet are the locks that are still the store's own: each belongs into
// the type of its concern.
var notMovedYet = map[string]bool{}

// Each lock belongs to the type of its concern. One that is a field of Store
// could be taken by every method of the package, in any order.
func TestStoreHoldsNoLockOfItsOwn(t *testing.T) {
	locks := []reflect.Type{
		reflect.TypeFor[sync.Mutex](), reflect.TypeFor[sync.RWMutex](), reflect.TypeFor[sync.WaitGroup](),
		reflect.TypeFor[sync.Once](), reflect.TypeFor[sync.Map](), reflect.TypeFor[repoLock](),
	}
	left := map[string]bool{}
	st := reflect.TypeFor[Store]()
	for i := range st.NumField() {
		f := st.Field(i)
		// merging is a set of names and orders nothing
		if !slices.Contains(locks, f.Type) || f.Name == "merging" {
			continue
		}
		left[f.Name] = true
		if !notMovedYet[f.Name] {
			t.Errorf("Store.%s is a %s: it belongs into the type of its concern", f.Name, f.Type)
		}
	}
	for name := range notMovedYet {
		if !left[name] {
			t.Errorf("Store has no lock %s: take it off notMovedYet", name)
		}
	}
}

// The inner lock of a concern is taken by the methods of its type only.
func TestConcernLocksStayInTheirTypes(t *testing.T) {
	inner := []string{"s.cfg.mu.", "s.subs.mu.", "s.locks.mu.", "s.heads.mu.", "s.repos.mu.", "s.tplHist.mu.", "s.views.setUp.", "s.scans.eng.",
		"s.checks.queue.mu.", "s.checks.runs.mu."}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		read++
		n := 0
		for line := range strings.Lines(string(b)) {
			n++
			for _, lock := range inner {
				if strings.Contains(line, lock) {
					t.Errorf("%s:%d takes %s outside its type", name, n, strings.TrimSuffix(lock, "."))
				}
			}
		}
	}
	if read < 10 {
		t.Errorf("only %d files read: the search looks in the wrong place", read)
	}
}

// inTime fails the test when fn has not returned after 2 seconds.
func inTime(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: it waits", what)
	}
}

func TestCfgStateSetHandsBackSubscribers(t *testing.T) {
	var c cfgState
	var told []string
	c.subscribe(func(v config.Config) { told = append(told, "1 "+v.Workflow) })
	c.subscribe(func(v config.Config) { told = append(told, "2 "+v.Workflow) })
	v := config.Config{Workflow: "simple", Sections: []string{"A"}}
	subs := c.set(v)
	if len(told) != 0 {
		t.Errorf("set told them itself: %q", told)
	}
	for _, fn := range subs {
		fn(v)
	}
	if want := []string{"1 simple", "2 simple"}; !slices.Equal(told, want) {
		t.Errorf("told %q, want %q", told, want)
	}
	if got := c.get(); !reflect.DeepEqual(got, v) {
		t.Errorf("get %+v, want %+v", got, v)
	}
}

func TestRepoLocksOnePerEngagement(t *testing.T) {
	l := &repoLocks{warn: time.Nanosecond}
	l.main.set = l
	a, b := l.engagement("a"), l.engagement("b")
	if a != l.engagement("a") || a == b {
		t.Fatal("not one lock per engagement")
	}
	l.main.Lock()
	b.Lock()
	st := l.states(time.Now())
	if len(st) != 2 || st[0].Eng != "" || st[1].Eng != "b" || st[0].Held <= 0 || st[1].Held <= 0 {
		t.Errorf("held: %+v", st)
	}
	l.main.Unlock()
	b.Unlock()
	if st := l.states(time.Now()); len(st) != 0 {
		t.Errorf("free: %+v", st)
	}

	// without a logger a long wait is no line and no crash
	a.Lock()
	inTime(t, "a lock given back", func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer a.Unlock()
			a.Lock()
		}()
		for a.waiting.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		a.Unlock()
		<-done
	})
}

func TestScanLocksOnePerEngagement(t *testing.T) {
	var l scanLocks
	a := l.engagement("a")
	if a != l.engagement("a") || a == l.engagement("b") {
		t.Error("not one lock per engagement")
	}
}

// A HEAD read before a push landed is not kept after it.
func TestHeadCacheKeepsNoReadFromBeforeADrop(t *testing.T) {
	var h headCache
	g := h.generation()
	h.drop("acme")
	h.put("acme", "abc", g)
	if got, ok := h.get("acme"); ok {
		t.Errorf("kept %q, read before the drop", got)
	}
	h.put("acme", "def", h.generation())
	if got, ok := h.get("acme"); !ok || got != "def" {
		t.Errorf("%q %v, want def", got, ok)
	}
	h.drop("acme")
	if got, ok := h.get("acme"); ok {
		t.Errorf("%q is there after a drop", got)
	}
}

func TestRepoCacheCountsDeletions(t *testing.T) {
	var c repoCache
	first, second := c.startDelete("a"), c.startDelete("a")
	got := c.inDeletion()
	if len(got) != 1 || got["a"] != 2 {
		t.Errorf("two in progress: %v", got)
	}
	got["a"], got["b"] = 9, 9
	first()
	if got := c.inDeletion(); len(got) != 1 || got["a"] != 1 {
		t.Errorf("one in progress: %v", got)
	}
	second()
	if got := c.inDeletion(); len(got) != 0 {
		t.Errorf("none in progress: %v", got)
	}
}

func TestTplHistCacheLoadsOncePerHead(t *testing.T) {
	var c tplHistCache
	loads := 0
	var fail error
	load := func() (map[string][]TemplateVersion, error) {
		loads++
		return map[string][]TemplateVersion{"xss": {{N: loads}}}, fail
	}
	for _, step := range []struct {
		head  string
		fail  error
		loads int // so far
	}{
		{"h1", nil, 1}, {"h1", nil, 1},
		{"h2", nil, 2}, {"h2", nil, 2},
		{"", nil, 3}, {"", nil, 4}, // no commit yet, or not known
		{"h3", errors.New("no git"), 5}, {"h3", nil, 6}, {"h3", nil, 6},
	} {
		fail = step.fail
		m, err := c.get(step.head, load)
		if err != step.fail || loads != step.loads {
			t.Fatalf("%+v: %v after %d loads", step, err, loads)
		}
		if err == nil && m["xss"][0].N != loads {
			t.Fatalf("%+v: the versions of load %d", step, m["xss"][0].N)
		}
	}
}

// jobIDs are the runs' ids, in order.
func jobIDs(js []checkJob) []int64 {
	var ids []int64
	for _, j := range js {
		ids = append(ids, j.id)
	}
	return ids
}

// A free slot goes to the accounts in turn, and to an account's oldest run.
func TestCheckQueueTakesFairest(t *testing.T) {
	var q checkQueue
	for i, by := range []string{"alice", "alice", "alice", "bob", "bob"} {
		if !q.add(checkJob{id: int64(i + 1), by: by}) {
			t.Fatalf("run %d is not queued", i+1)
		}
	}
	last := ""
	for _, want := range []int64{1, 4, 2, 5, 3} {
		if last != "" {
			q.release(last)
		}
		got := q.take(1)
		if ids := jobIDs(got); !slices.Equal(ids, []int64{want}) {
			t.Fatalf("took %v, want %d", ids, want)
		}
		last = got[0].by
		if more := q.take(1); len(more) != 0 {
			t.Fatalf("took %v with no slot free", jobIDs(more))
		}
	}
	q.release(last)
	if running, queued := q.counts(); running != 0 || queued != 0 {
		t.Errorf("at the end %d running, %d queued", running, queued)
	}
}

func TestCheckQueueStopDropsWaiting(t *testing.T) {
	var q checkQueue
	q.add(checkJob{id: 1, by: "alice"})
	q.add(checkJob{id: 2, by: "alice"})
	q.take(1)
	if ids := jobIDs(q.stop()); !slices.Equal(ids, []int64{2}) {
		t.Errorf("stop dropped %v, want 2", ids)
	}
	if q.add(checkJob{id: 3, by: "bob"}) {
		t.Error("a run is queued after the stop")
	}
	if running, queued := q.counts(); running != 1 || queued != 0 {
		t.Errorf("%d running, %d queued; want 1 and 0", running, queued)
	}
}

func TestCheckQueueRemove(t *testing.T) {
	var q checkQueue
	q.add(checkJob{id: 1, by: "alice"})
	q.add(checkJob{id: 2, by: "bob"})
	if !q.waits(1) {
		t.Error("run 1 does not wait")
	}
	if j, ok := q.remove(1); !ok || j.id != 1 || j.by != "alice" {
		t.Errorf("removed %+v %v", j, ok)
	}
	if _, ok := q.remove(1); ok {
		t.Error("removed twice")
	}
	if q.waits(1) || !q.waits(2) {
		t.Errorf("run 1 waits: %v, run 2 waits: %v", q.waits(1), q.waits(2))
	}
}

// A run that is forgotten ends its stop: whoever waits for the end goes on,
// and a cancel before it stays the cause.
func TestRunTableForgetEndsItsStop(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		var r runTable
		st := r.newStop("k", context.Background())
		r.set("k", 7)
		if cancelled {
			st.cancel(errCancelled)
		}
		r.forget("k")
		select {
		case <-st.done:
		default:
			t.Error("done is open")
		}
		if st.ctx.Err() == nil || userCancelled(st.ctx) != cancelled {
			t.Errorf("cancelled %v: the context ended with %v", cancelled, context.Cause(st.ctx))
		}
		if id, stop, ok := r.get("k"); ok || stop != nil {
			t.Errorf("still there: %d %v", id, stop)
		}
		r.forget("k")
		r.forget("unknown")
	}
}

func TestRunTableGetHasRunAndStop(t *testing.T) {
	var r runTable
	r.set("k", 7)
	if id, stop, ok := r.get("k"); id != 7 || stop != nil || !ok {
		t.Errorf("starting: %d %v %v", id, stop, ok)
	}
	st := r.newStop("k", context.Background())
	if id, stop, ok := r.get("k"); id != 7 || stop != st || !ok {
		t.Errorf("started: %d %v %v", id, stop, ok)
	}
}

func TestRunTableHoldsPending(t *testing.T) {
	var r runTable
	if r.holds("k", pendingRun) {
		t.Error("holds a run of an unknown finding")
	}
	r.set("k", pendingRun)
	if !r.holds("k", 42) {
		t.Error("a start under way does not count")
	}
	r.set("k", 7)
	if r.holds("k", 42) || !r.holds("k", 7) {
		t.Errorf("run 7 is held: 42 %v, 7 %v", r.holds("k", 42), r.holds("k", 7))
	}
	r.set("a", fixRun)
	r.set("b", fixRun)
	if n := r.fixes(); n != 2 {
		t.Errorf("%d fixes, want 2", n)
	}
}

// The gate reads the runs inside a transaction that a start may wait for, and
// a move reads them under the engagements' locks: neither waits for a start.
func TestRunsNeverWaitOnStart(t *testing.T) {
	s := &Store{}
	key := checkKey(eng, "F-001")
	s.checks.start.Lock()
	defer s.checks.start.Unlock()
	for what, fn := range map[string]func(){
		"setRunning":   func() { s.setRunning(key, 7, false) },
		"inProgress":   func() { s.inProgress(key, 7) },
		"CheckRunning": func() { s.CheckRunning(eng, "F-001") },
		"FixRunning":   func() { s.FixRunning(eng, "F-001") },
		"forgetting":   func() { s.setRunning(key, 0, true) },
	} {
		inTime(t, what+" while a check starts", fn)
	}
}

func TestFixContextStop(t *testing.T) {
	var f fixContext
	ctx := f.get()
	if ctx != f.get() || ctx.Err() != nil {
		t.Errorf("not one context, or ended already: %v", ctx.Err())
	}
	f.stop()
	if ctx.Err() == nil {
		t.Error("stop does not end it")
	}
	var early fixContext
	early.stop()
	if early.get().Err() == nil {
		t.Error("a fix after the stop runs")
	}
}

// A subscriber may add another while it is told: that one hears from the next
// change on.
func TestSubscribersAddWhileTelling(t *testing.T) {
	s := &Store{}
	var late []string
	first := true
	s.OnChange(func(Change) {
		if first {
			first = false
			s.OnChange(func(c Change) { late = append(late, c.Eng) })
			s.OnEvent(func(e Event) { late = append(late, e.Eng) })
		}
	})
	inTime(t, "a change", func() { s.notify(Change{Eng: "one"}) })
	if len(late) != 0 {
		t.Errorf("told the change in progress: %q", late)
	}
	inTime(t, "the next change", func() { s.notify(Change{Eng: "two"}) })
	inTime(t, "an event", func() { s.Emit(Event{Eng: "three"}) })
	if want := []string{"two", "three"}; !slices.Equal(late, want) {
		t.Errorf("told %q, want %q", late, want)
	}
}
