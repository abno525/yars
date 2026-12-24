package store

import (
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
var notMovedYet = map[string]bool{
	"queueMu": true, "checksMu": true, "runningMu": true, "checkWG": true, "fixOnce": true,
}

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
	inner := []string{"s.cfg.mu.", "s.subs.mu.", "s.locks.mu.", "s.heads.mu.", "s.repos.mu.", "s.tplHist.mu.", "s.views.setUp.", "s.scans.eng."}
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
