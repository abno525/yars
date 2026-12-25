package index

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

var (
	uDora = config.User{Username: "dora", Role: "director"}
	noon  = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
)

// retest makes engagement id a retest of source's findings dirs.
func retest(t *testing.T, s *store.Store, id, source string, dirs ...string) {
	t.Helper()
	if err := s.CreateRetest(store.Engagement{ID: id, Name: id}, source, dirs, "", uDora); err != nil {
		t.Fatal(err)
	}
}

// putCopy sets a copy's status and result, with a workflow event at ts.
func putCopy(t *testing.T, s *store.Store, eng, fid, status, result string, ts time.Time) {
	t.Helper()
	st, err := s.DB().State(eng, fid)
	if err != nil {
		t.Fatal(err)
	}
	st.Status, st.RetestResult = status, result
	if err := s.DB().TxFor(eng, func(tx *db.Tx) error {
		if err := tx.PutState(eng, fid, st); err != nil {
			return err
		}
		return tx.AddMessage(eng, fid, chat.Message{ID: chat.NewID(), TS: ts, User: "dora", Event: "approve"})
	}); err != nil {
		t.Fatal(err)
	}
}

// outcomeOf is the outcome of finding fid of eng as "<engagement> <result>",
// "" for none.
func outcomeOf(t *testing.T, ix *Index, eng, fid string, visible store.Sight) string {
	t.Helper()
	m, err := ix.Outcomes(eng, visible)
	if err != nil {
		t.Fatal(err)
	}
	o, ok := m[fid]
	if !ok {
		return ""
	}
	if o.ID != fid || o.Dir == "" {
		t.Fatalf("outcome of %s: %+v", fid, o)
	}
	return o.EngID + " " + o.Result
}

// The outcome of a finding is the result of its latest finished retest: a
// copy that is complete or reported and has a result.
func TestOutcomes(t *testing.T) {
	ix, s := fixture(t)
	want := func(when, want string) {
		t.Helper()
		if got := outcomeOf(t, ix, "acme", "F-001", everywhere); got != want {
			t.Fatalf("%s: %q, want %q", when, got, want)
		}
	}
	want("no retest", "")
	retest(t, s, "rt1", "acme", "F-001-a")
	for status, w := range map[string]string{"draft": "", "verification": "", "withdrawn": "", "complete": "rt1 fixed", "reported": "rt1 fixed"} {
		putCopy(t, s, "rt1", "F-001", status, "fixed", noon)
		want(status, w)
	}
	putCopy(t, s, "rt1", "F-001", "complete", "", noon)
	want("no result", "")
	putCopy(t, s, "rt1", "F-001", "complete", "not_fixed", noon)
	retest(t, s, "rt2", "acme", "F-001-a")
	want("the second one not finished", "rt1 not_fixed")
	putCopy(t, s, "rt2", "F-001", "complete", "fixed", noon)
	want("both at the same time", "rt2 fixed")
	putCopy(t, s, "rt1", "F-001", "complete", "not_fixed", noon.Add(time.Hour))
	want("the first one later", "rt1 not_fixed")
	putCopy(t, s, "rt2", "F-001", "reported", "risk_accepted", noon.Add(2*time.Hour))
	want("the second one later", "rt2 risk_accepted")
	// a withdrawn original has it too; another engagement has none
	setStatus(t, s, "acme", "F-001", "withdrawn")
	want("withdrawn original", "rt2 risk_accepted")
	if m, err := ix.Outcomes("other", everywhere); err != nil || len(m) != 0 {
		t.Fatalf("other: %+v %v", m, err)
	}
	if m, err := ix.Outcomes("none", everywhere); err != nil || len(m) != 0 {
		t.Fatalf("unknown engagement: %+v %v", m, err)
	}
}

// A retest of a retest counts for the first original too.
func TestOutcomesOfChain(t *testing.T) {
	ix, s := fixture(t)
	retest(t, s, "rt1", "acme", "F-001-a")
	putCopy(t, s, "rt1", "F-001", "complete", "not_fixed", noon)
	retest(t, s, "rt2", "rt1", "F-001-a")
	for _, eng := range []string{"acme", "rt1"} {
		if got, want := outcomeOf(t, ix, eng, "F-001", everywhere), map[string]string{"acme": "rt1 not_fixed"}[eng]; got != want {
			t.Fatalf("%s before: %q, want %q", eng, got, want)
		}
	}
	putCopy(t, s, "rt2", "F-001", "complete", "fixed", noon.Add(time.Hour))
	for _, eng := range []string{"acme", "rt1"} {
		if got := outcomeOf(t, ix, eng, "F-001", everywhere); got != "rt2 fixed" {
			t.Fatalf("%s: %q", eng, got)
		}
	}
	// the step in between may be one the viewer cannot see
	if got := outcomeOf(t, ix, "acme", "F-001", store.SightOf("acme", "rt2")); got != "rt2 fixed" {
		t.Fatalf("without rt1: %q", got)
	}
	if got := outcomeOf(t, ix, "rt2", "F-001", everywhere); got != "" {
		t.Fatalf("the last copy itself: %q", got)
	}
	// a row that names itself through another does not hang
	st, _ := s.DB().State("rt1", "F-001")
	st.RetestSource = "rt2/F-001-a"
	if err := s.DB().TxFor("rt1", func(tx *db.Tx) error { return tx.PutState("rt1", "F-001", st) }); err != nil {
		t.Fatal(err)
	}
	if got := outcomeOf(t, ix, "rt1", "F-001", everywhere); got != "rt2 fixed" {
		t.Fatalf("a ring: %q", got)
	}
}

// A finding first written in a retest is no copy: a retest of it says nothing
// about the original engagement's finding with the same number.
func TestOutcomeNotForUnrelatedNumber(t *testing.T) {
	ix, s := fixture(t)
	retest(t, s, "rt1", "acme", "F-001-a")
	f, err := s.CreateFinding("rt1", "New here", alice)
	if err != nil {
		t.Fatal(err)
	}
	fid := f.F.Meta.ID
	if fid != "F-002" { // acme has one too
		t.Fatalf("the new finding is %s", fid)
	}
	setStatus(t, s, "rt1", fid, "complete")
	retest(t, s, "rt2", "rt1", f.Dir)
	putCopy(t, s, "rt2", fid, "complete", "fixed", noon)
	if got := outcomeOf(t, ix, "rt1", fid, everywhere); got != "rt2 fixed" {
		t.Fatalf("rt1: %q", got)
	}
	if got := outcomeOf(t, ix, "acme", fid, everywhere); got != "" {
		t.Fatalf("acme: %q", got)
	}
}

// A retest the viewer cannot see gives nothing and does not hide an older one
// they can.
func TestOutcomesVisible(t *testing.T) {
	ix, s := fixture(t)
	retest(t, s, "rt1", "acme", "F-001-a")
	retest(t, s, "rt2", "acme", "F-001-a")
	putCopy(t, s, "rt1", "F-001", "complete", "not_fixed", noon)
	putCopy(t, s, "rt2", "F-001", "complete", "fixed", noon.Add(time.Hour))
	for _, c := range []struct {
		visible store.Sight
		want    string
	}{
		{everywhere, "rt2 fixed"},
		{store.SightOf("acme", "rt1", "rt2"), "rt2 fixed"},
		{store.SightOf("acme", "rt1"), "rt1 not_fixed"},
		{store.SightOf("acme"), ""},
		{store.SightOf(), ""},
		{store.Sight{}, ""},
	} {
		if got := outcomeOf(t, ix, "acme", "F-001", c.visible); got != c.want {
			t.Errorf("%v: %q, want %q", c.visible, got, c.want)
		}
	}
}

// The original is found by its ID: a push may rename its folder.
func TestOutcomeAfterFolderRename(t *testing.T) {
	ix, s := fixture(t)
	retest(t, s, "rt1", "acme", "F-001-a")
	putCopy(t, s, "rt1", "F-001", "complete", "fixed", noon)
	er, err := s.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"mv", filepath.Join("findings", "F-001-a"), filepath.Join("findings", "F-001-renamed")},
		{"-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qm", "rename"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", er.Dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	s.Invalidate("acme")
	if _, err := s.Finding("acme", "F-001-renamed"); err != nil {
		t.Fatal(err)
	}
	if got := outcomeOf(t, ix, "acme", "F-001", everywhere); got != "rt1 fixed" {
		t.Fatalf("renamed: %q", got)
	}
}

// The outcomes are worked out once for each state of the table.
func TestOutcomesCached(t *testing.T) {
	ix, s := fixture(t)
	retest(t, s, "rt1", "acme", "F-001-a")
	putCopy(t, s, "rt1", "F-001", "complete", "not_fixed", noon)
	outcomeOf(t, ix, "acme", "F-001", everywhere)
	n := ix.outcomeBuilds.Load()
	outcomeOf(t, ix, "acme", "F-001", store.SightOf())
	outcomeOf(t, ix, "rt1", "F-001", everywhere)
	if got := ix.outcomeBuilds.Load(); n != 1 || got != n {
		t.Fatalf("%d builds, then %d", n, got)
	}
	if err := s.SetRetestResult("rt1", "F-001-a", "fixed", uDora); err != nil {
		t.Fatal(err)
	}
	if got := outcomeOf(t, ix, "acme", "F-001", everywhere); got != "rt1 fixed" || ix.outcomeBuilds.Load() != n+1 {
		t.Fatalf("after a change: %q, %d builds", got, ix.outcomeBuilds.Load())
	}
}
