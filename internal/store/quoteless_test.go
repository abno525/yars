package store

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// scriptFinds gives the rule scr a script that reports the results, a JSON
// array.
func scriptFinds(t *testing.T, dir, results string) {
	t.Helper()
	p := filepath.Join(dir, ".yars", "rules", "x.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\ncat >/dev/null\necho '"+results+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// openMessages are the messages of the finding's open checks, sorted.
func openMessages(t *testing.T, s *Store, fd string) []string {
	t.Helper()
	open, err := s.OpenChecks(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, v := range open {
		out = append(out, v.Message)
	}
	slices.Sort(out)
	return out
}

// deniedWords are YARS's own words for what holds Sign off now, which count
// the open results.
func deniedWords(t *testing.T, s *Store, fd string) string {
	t.Helper()
	d, err := s.BlockingNow(eng, fd, workflow.Clear, uBob)
	if err != nil || d == nil {
		t.Fatalf("nothing holds Sign off: %v", err)
	}
	return d.Own
}

const (
	noProof   = `{"message":"No proof of concept"}`
	noVersion = `{"message":"No affected version"}`
)

// Results of a script without a quote are told apart by their message: each is
// a row of its own, with a thread of its own, and is dismissed and restored on
// its own, now and in later runs.
func TestResultsWithoutAQuoteAreKeptApart(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: scr\n  script: x.sh\n")
	scriptFinds(t, dir, "["+noProof+","+noVersion+"]")
	st := checked(t, s, fd)
	if len(st.Results) != 2 || st.Steps[0].Hits != 2 || st.Results[0].Thread == st.Results[1].Thread {
		t.Fatalf("results %+v, steps %+v", st.Results, st.Steps)
	}
	if got := openMessages(t, s, fd); len(got) != 2 {
		t.Fatalf("open %q", got)
	}
	if items, err := s.CheckItems(load(t, s, fd)); err != nil || len(items) != 2 {
		t.Fatalf("listed %+v %v", items, err)
	}
	if got := deniedWords(t, s, fd); got != "cannot sign off: 2 open check results (scr)" {
		t.Errorf("a refusal counts %q", got)
	}
	// named without its message it could be either
	proof := Named{Rule: "scr", Target: "finding", Message: "No proof of concept"}
	either := Named{Rule: "scr"}
	if err := s.DismissNamed(eng, fd, either, "x", uBob); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "scr has 2 results without a quote there; name the message") {
		t.Fatalf("either: %v", err)
	}
	if err := s.DismissNamed(eng, fd, Named{Rule: "scr", Message: "No such words"}, "x", uBob); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "no violation scr with that message") {
		t.Fatalf("another message: %v", err)
	}
	if err := s.DismissNamed(eng, fd, proof, "none is needed here", uBob); err != nil {
		t.Fatal(err)
	}
	if got := openMessages(t, s, fd); !slices.Equal(got, []string{"No affected version"}) {
		t.Fatalf("open after one is dismissed: %q", got)
	}
	// a later run that says something else about the finding
	scriptFinds(t, dir, `[{"message":"Client name in the text"},`+noProof+`]`)
	st = checked(t, s, fd)
	if got := openMessages(t, s, fd); !slices.Equal(got, []string{"Client name in the text"}) {
		t.Fatalf("open after another run: %q", got)
	}
	if runs, err := s.DB().LatestRuns([][2]string{{eng, load(t, s, fd).F.Meta.ID}}); err != nil || runs[eng+"/F-001"].Errors != 1 {
		t.Fatalf("counted %+v %v", runs, err)
	}
	if err := s.RestoreNamed(eng, fd, either, uBob); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("restore of either: %v", err)
	}
	if err := s.RestoreNamed(eng, fd, proof, uBob); err != nil {
		t.Fatal(err)
	}
	if got := openMessages(t, s, fd); len(got) != 2 {
		t.Fatalf("open after the restore: %q", got)
	}
	// alone in its place it needs no message, and one that a run no longer
	// finds is restored by it
	scriptFinds(t, dir, "["+noProof+"]")
	checked(t, s, fd)
	if err := s.DismissNamed(eng, fd, either, "fine", uBob); err != nil {
		t.Fatal(err)
	}
	scriptFinds(t, dir, "["+noVersion+"]")
	checked(t, s, fd)
	if err := s.RestoreNamed(eng, fd, proof, uBob); err != nil {
		t.Fatal(err)
	}
	if ds, err := s.Dismissals(eng, "F-001"); err != nil || len(ds) != 0 {
		t.Fatalf("dismissals %+v %v", ds, err)
	}
}

// Two rules of one ID that do not load are two open checks.
func TestBrokenRulesOfOneIDAreListed(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: x\n  regex_forbid: '(a'\n- id: x\n  regex_forbid: '(b'\n")
	if got := openMessages(t, s, fd); len(got) != 2 {
		t.Fatalf("open %q", got)
	}
	if got := deniedWords(t, s, fd); got != "cannot sign off: 2 open check results (x)" {
		t.Errorf("a refusal counts %q", got)
	}
}

// A pattern's or a built-in check's result without a quote is the one of its
// rule in that place: it stays dismissed when the rule's message is edited.
func TestDismissalOutlivesAnEditedMessage(t *testing.T) {
	s, dir, fd := ready(t)
	rule := "- id: need\n  target: section:Impact\n  regex_require: 'CVE-'\n  require_nonempty: true\n  message: Name a CVE\n"
	withRules(t, s, dir, rule)
	checked(t, s, fd)
	if err := s.DismissWhy(eng, fd, "need", "section:Impact", "", "there is none", uBob); err != nil {
		t.Fatal(err)
	}
	withRules(t, s, dir, strings.Replace(rule, "Name a CVE", "Give the CVE", 1))
	if got := openMessages(t, s, fd); len(got) != 0 {
		t.Fatalf("open %q", got)
	}
	checked(t, s, fd)
	if got := openMessages(t, s, fd); len(got) != 0 {
		t.Fatalf("open after a run %q", got)
	}
}

// A dismissal an older version keyed by the place alone, whose result no
// stored run names, goes on for the first result the next run finds there: the
// one the older version showed. It covers no other.
func TestDismissalOfAnOlderVersionIsSettled(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: scr\n  script: x.sh\n")
	scriptFinds(t, dir, "["+noProof+","+noVersion+"]")
	if err := s.DB().TxFor(eng, func(tx *db.Tx) error {
		return tx.Dismiss(db.Dismissal{Eng: eng, Fid: "F-001", Rule: "scr", QuoteHash: ViolationHash("finding", ""), Level: "error", By: "bob", Reason: "old", Covers: 1})
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		checked(t, s, fd)
		if got := openMessages(t, s, fd); !slices.Equal(got, []string{"No affected version"}) {
			t.Fatalf("open %q", got)
		}
		ds, err := s.Dismissals(eng, "F-001")
		if err != nil || len(ds) != 1 || ds[db.DismissKey("scr", db.SaidHash("finding", "No proof of concept"))].Reason != "old" {
			t.Fatalf("dismissals %+v %v", ds, err)
		}
	}
}

// Older versions gave every result without a quote of a rule in one place the
// same thread. It stays with the one it was for last; another result gets its
// own, and neither resolves or reopens the other's.
func TestThreadOfAnOlderVersionIsOneResults(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: scr\n  script: x.sh\n")
	scriptFinds(t, dir, "["+noProof+"]")
	old := checked(t, s, fd).Results[0].Thread
	// the run after it said something else, in the same thread
	scriptFinds(t, dir, "["+noVersion+"]")
	id := checked(t, s, fd).Run.ID
	if _, err := s.DB().Exec("UPDATE check_results SET thread = ? WHERE run_id = ?", old, id); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().TxFor(eng, func(tx *db.Tx) error {
		return tx.AddMessage(eng, "F-001", chat.Message{ID: chat.NewID(), User: CheckUser, Reopens: old})
	}); err != nil {
		t.Fatal(err)
	}
	scriptFinds(t, dir, "["+noProof+","+noVersion+"]")
	threads := map[string]string{} // message: thread
	for range 2 {
		for _, r := range checked(t, s, fd).Results {
			threads[r.Message] = r.Thread
		}
		if threads["No affected version"] != old || threads["No proof of concept"] == old || threads["No proof of concept"] == "" {
			t.Fatalf("threads %v, the old one is %s", threads, old)
		}
	}
	if err := s.DismissNamed(eng, fd, Named{Rule: "scr", Message: "No proof of concept"}, "none is needed", uBob); err != nil {
		t.Fatal(err)
	}
	checked(t, s, fd)
	msgs, err := s.Chat(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range chat.Timeline(msgs) {
		if th := it.Thread; th != nil && (th.Root.ID == old && (th.Resolved || len(th.Replies) > 0) || th.Root.ID == threads["No proof of concept"] && !th.Resolved) {
			t.Errorf("thread %+v", th)
		}
	}
}

// A script's results without a quote are told apart by what they say when a fix
// is judged: the one that was there is no new problem, another one is. A
// message that counts what is left has changed, but nothing came with it. Each
// fix is judged by what the rule found after the one before it, and a result
// with a quote that the rule left out in between is still the old one.
func TestFixWithResultsWithoutAQuote(t *testing.T) {
	const script = `#!/bin/sh
in=$(cat)
say() { printf '%s{"message":"%s","target":"section:Impact","quote":"%s"}' "$sep" "$1" "$2"; sep=,; }
sep=
printf '['
case $in in *zoo*) say "No zoo" zoo;; esac
case $in in *cow*) say "No cow" cow;; esac
case $in in *sea*cow*goat*) ;; *goat*) say "No goat" goat;; esac
case $in in *zoo*cow*pig*) say "3 animals" "";; *zoo*pig*|*cow*pig*) say "2 animals" "";; *pig*) say "1 animal" "";; esac
case $in in *bar*) say "No proof of concept" "";; esac
echo ']'
`
	const came = "Not fixed: the rule finds a new problem (No proof of concept)."
	for _, c := range []struct {
		name, impact string
		zoo, cow     [2]string // what the AI replaces for these two, and with what
		want         map[string]int
	}{
		{"the other results stay", "a zoo here\n\nthe cow there\n\nthe pig in the bar", [2]string{"zoo", "sea"}, [2]string{"cow", "hut"}, map[string]int{"Fixed.": 2}},
		{"another result comes", "a zoo here", [2]string{"zoo", "bar"}, [2]string{}, map[string]int{came: 1}},
		{"one comes for two", "a zoo and a cow", [2]string{"zoo and a cow", "bar"}, [2]string{"zoo and a cow", "bar"}, map[string]int{came: 2}},
		{"one comes with the second fix", "a zoo here\n\nthe cow there", [2]string{"zoo", "sea"}, [2]string{"cow", "bar"}, map[string]int{"Fixed.": 1, came: 1}},
		{"one goes and comes back", "a zoo in the bar\n\nthe cow there", [2]string{"zoo in the bar", "sea"}, [2]string{"cow", "bar"}, map[string]int{"Fixed.": 1, came: 1}},
		{"one is left out in between", "a zoo here\n\nthe cow there\n\na goat", [2]string{"zoo", "sea"}, [2]string{"cow", "hut"}, map[string]int{"Fixed.": 2, "Not fixed: the AI changed nothing.": 1}},
	} {
		s, _, fd, _ := fixReadyWith(t, c.impact, "- id: scr\n  script: s.sh\n  level: warning\n", map[string]string{"s.sh": script}, func(v rules.Violation, _, body string) (string, error) {
			to := map[string][2]string{"zoo": c.zoo, "cow": c.cow}[v.Quote]
			return strings.Replace(body, to[0], to[1], 1), nil
		})
		fixed(t, s, fd)
		if got := fixTexts(t, s, fd); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
