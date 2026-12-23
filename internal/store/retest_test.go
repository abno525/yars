package store

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// srcFixture: engagement 2026-11-acme with F-001 (complete, cleared by bob),
// F-002 (draft) and F-003 (draft).
func srcFixture(t *testing.T) (*Store, string) {
	t.Helper()
	s, dir, fd := ready(t)
	s.UpdateDetails(eng, fd, map[string]string{"Location": "/login"}, "", alice)
	s.UpdateSection(eng, fd, "Impact", "DB read", "", alice)
	s.Transition(eng, fd, workflow.Submit, "", uAlice)
	s.Transition(eng, fd, workflow.Clear, "", uBob)
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatal(err)
	}
	s.PostChat(eng, fd, chatMsgText("old discussion"), uBob)
	s.CreateFinding(eng, "XSS", alice)
	s.CreateFinding(eng, "CSRF", alice)
	return s, dir
}

func chatMsgText(s string) chat.Message { return chat.Message{Text: s} }

// approve takes finding fd of engagement e from draft to complete, as its
// author, bob and dora would: only a complete finding is retested (Q11).
func approve(t *testing.T, s *Store, e, fd string) {
	t.Helper()
	ref, err := s.Finding(e, fd)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetReviewers(e, fd, []string{"bob"}, uDora); err != nil {
		t.Fatal(err)
	}
	if ref.F.Meta.Severity == "" {
		if err := s.UpdateSeverity(e, fd, "high", "", uDora); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		a workflow.Action
		u config.User
	}{{workflow.Submit, config.User{Username: ref.F.Meta.Author, Role: "pentester"}}, {workflow.Clear, uBob}, {workflow.Approve, uDora}} {
		if err := s.Transition(e, fd, step.a, "", step.u); err != nil {
			t.Fatalf("%s %s: %v", step.a, fd, err)
		}
	}
}

// whileComplete runs fn with finding fid of engagement e stored as complete,
// then puts its state back: for tests that copy a finding into a retest and
// go on to change the original as its author.
func whileComplete(t *testing.T, s *Store, e, fid string, fn func()) {
	t.Helper()
	put := func(st db.State) {
		t.Helper()
		if err := s.db.TxFor(e, func(tx *db.Tx) error { return tx.PutState(e, fid, st) }); err != nil {
			t.Fatal(err)
		}
	}
	prev, err := s.db.State(e, fid)
	if err != nil {
		t.Fatal(err)
	}
	st := prev
	st.Status, st.ApprovedHash = "complete", ""
	put(st)
	fn()
	put(prev)
}

// A withdrawn finding is not part of the report, so it can't be retested.
func TestRetestSkipsWithdrawn(t *testing.T) {
	s, _ := srcFixture(t)
	if err := s.Withdraw(eng, "F-002-xss", WithdrawAs{Type: "other"}, "duplicate", uAlice, nil); err != nil {
		t.Fatal(err)
	}
	err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection", "F-002-xss"}, "", uDora)
	if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "withdrawn") {
		t.Fatalf("err %v", err)
	}
}

func treeHash(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir // git maintains its own files in the background
		}
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = sha256.Sum256(b)
		}
		return nil
	})
	return out
}

func TestCreateRetest(t *testing.T) {
	s, dir := srcFixture(t)
	e := Engagement{ID: "2027-01-acme-retest", Name: "ACME retest"}
	approve(t, s, eng, "F-003-csrf")
	if err := s.CreateRetest(e, eng, []string{"F-001-sql-injection", "F-003-csrf"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if got := logOf(t, filepath.Join(dir, "engagements", "2027-01-acme-retest"), "%an|%s"); got != "dora|engagement 2027-01-acme-retest: retest of 2026-11-acme (2 findings)" {
		t.Fatalf("commit %q", got)
	}
	ne, err := s.Engagement("2027-01-acme-retest")
	if err != nil || ne.Type != "retest" || ne.Source != eng {
		t.Fatalf("engagement %+v %v", ne, err)
	}
	refs, _ := s.ListFindings("2027-01-acme-retest")
	if len(refs) != 2 || refs[0].Dir != "F-001-sql-injection" {
		t.Fatalf("refs %+v", refs)
	}
	m := refs[0].F.Meta
	if m.Status != "draft" || m.Author != "alice" || len(m.Reviewers) != 0 || len(m.ClearedBy) != 0 || m.Returned != nil {
		t.Fatalf("meta %+v", m)
	}
	if m.Retest == nil || m.Retest.Source != eng+"/F-001-sql-injection" || m.Retest.Result != "" {
		t.Fatalf("retest %+v", m.Retest)
	}
	if m.Severity != "high" || m.Details["Location"] != "/login" || m.Title != "SQL injection" {
		t.Fatalf("content not copied %+v", m)
	}
	if b, _ := refs[0].F.Section("Impact"); strings.TrimSpace(b) != "DB read" {
		t.Fatalf("impact %q", b)
	}
	if msgs, _ := s.Chat("2027-01-acme-retest", "F-001-sql-injection"); len(msgs) != 0 {
		t.Fatal("chat copied")
	}
	// new findings in the retest continue numbering
	nf, err := s.CreateFinding("2027-01-acme-retest", "New issue", uAlice.GitAuthor())
	if err != nil || nf.F.Meta.ID != "F-004" || nf.F.Meta.Retest != nil {
		t.Fatalf("new finding %+v %v", nf.F.Meta, err)
	}
}

// The copies' links and the team are written before the repository, and
// taken back when it fails: a retest is made whole or not at all, never
// copies that look like plain drafts. Here the links fail (the database
// refuses them) (backlog, M10).
func TestCreateRetestWholeOrNothing(t *testing.T) {
	s, dir := srcFixture(t)
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON finding_state WHEN NEW.eng = 'rt' BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", "rt")); err == nil {
		t.Fatal("the copies were written")
	}
	if _, err := s.Engagement("rt"); err == nil {
		t.Fatal("the retest engagement exists")
	}
	// the repository fails (no room for it): the links go again
	engs := filepath.Join(dir, "engagements")
	os.Chmod(engs, 0o555)
	defer os.Chmod(engs, 0o755)
	if os.Geteuid() != 0 {
		if err := s.CreateRetest(Engagement{ID: "rt2", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err == nil {
			t.Fatal("created in a read-only folder")
		}
		if st, _ := s.db.State("rt2", "F-001"); st.RetestSource != "" {
			t.Fatalf("a link was left: %+v", st)
		}
		if m, _ := s.db.Members("rt2"); len(m) != 0 {
			t.Fatalf("a team was left: %v", m)
		}
	}
}

// When the retest's repository cannot be made (here the main repository
// refuses the commit that records it), the links and team written first are
// taken back (M34 review).
func TestCreateRetestRepoFailsPurges(t *testing.T) {
	s, dir := srcFixture(t)
	hook := filepath.Join(dir, ".git", "hooks", "pre-commit")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err == nil {
		t.Fatal("created though the main repository refused")
	}
	if st, _ := s.db.State("rt", "F-001"); st.RetestSource != "" {
		t.Fatalf("a link was left: %+v", st)
	}
	if m, _ := s.db.Members("rt"); len(m) != 0 {
		t.Fatalf("a team was left: %v", m)
	}
	// the form says "try again": that works
	os.Remove(hook)
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatalf("trying again: %v", err)
	}
}

// A retest needs the database (its links and team live there): without
// one (a clone) it is refused before anything is written (backlog, M10).
func TestCreateRetestNeedsDB(t *testing.T) {
	s, dir := srcFixture(t)
	clone := New(s.repo, s.Config(), nil)
	if err := clone.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); !errors.Is(err, ErrNoDB) {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", "rt")); err == nil {
		t.Fatal("the retest engagement was written")
	}
}

// A copy brings its finding's attachments, so the screenshots its text
// shows (attachments/…) are there in the retest too (backlog, M7).
func TestRetestCopiesAttachments(t *testing.T) {
	s, dir := srcFixture(t)
	png := []byte("\x89PNG\r\n\x1a\n" + strings.Repeat("x", 64))
	if _, err := s.AddAttachment(eng, "F-003-csrf", "shot.png", png, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAttachment(eng, "F-003-csrf", "notes.txt", []byte("steps"), alice); err != nil {
		t.Fatal(err)
	}
	approve(t, s, eng, "F-003-csrf")
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection", "F-003-csrf"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	as, err := s.Attachments("rt", "F-003-csrf")
	if err != nil || len(as) != 2 || as[0].Name != "notes.txt" || as[1].Name != "shot.png" {
		t.Fatalf("attachments %+v %v", as, err)
	}
	if b, err := s.ReadAttachment("rt", "F-003-csrf", "attachments/shot.png"); err != nil || string(b) != string(png) {
		t.Fatalf("shot.png %v", err)
	}
	if as, _ := s.Attachments("rt", "F-001-sql-injection"); len(as) != 0 {
		t.Fatalf("a finding without attachments got %+v", as)
	}
	if out, err := exec.Command("git", "-C", filepath.Join(dir, "engagements", "rt"), "status", "--porcelain").Output(); err != nil || len(out) != 0 {
		t.Fatalf("not committed: %v\n%s", err, out)
	}
}

// A retest's engagement.yaml is written after its copies: a folder without
// one is no engagement, so a retest that a stop cut off while it was copied
// is never taken for a whole one. The attachments are large, so that the
// order shows in the files' times.
func TestRetestWritesEngagementFileLast(t *testing.T) {
	s, dir := srcFixture(t)
	body := []byte(strings.Repeat("GET / HTTP/1.1\n", 8<<20/15))
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if _, err := s.AddAttachment(eng, "F-003-csrf", name, body, alice); err != nil {
			t.Fatal(err)
		}
	}
	approve(t, s, eng, "F-003-csrf")
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-003-csrf"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	rt := filepath.Join(dir, "engagements", "rt")
	meta, err := os.Stat(filepath.Join(rt, "engagement.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := filepath.WalkDir(filepath.Join(rt, "findings"), func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		n++
		if meta.ModTime().Before(fi.ModTime()) {
			t.Errorf("engagement.yaml was written %s before %s", fi.ModTime().Sub(meta.ModTime()), e.Name())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("%d files under findings/", n)
	}
}

// Q13: an attachment over the 20 MB read limit (only a hand edit makes
// one) is refused before anything is written, naming the finding, the
// file and the limit.
func TestRetestOversizeAttachment(t *testing.T) {
	s, dir := srcFixture(t)
	big := filepath.Join(dir, "engagements", eng, "findings", "F-003-csrf", "attachments", "dump.png")
	if err := os.MkdirAll(filepath.Dir(big), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	f.Truncate(20<<20 + 1) // sparse: 20 MB and one byte
	f.Close()
	approve(t, s, eng, "F-003-csrf")
	err = s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection", "F-003-csrf"}, "", uDora)
	if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "finding F-003-csrf: attachment dump.png is larger than 20 MB") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", "rt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the retest was written")
	}
	if st, _ := s.db.State("rt", "F-001"); st.RetestSource != "" {
		t.Fatalf("a link was left: %+v", st)
	}
}

// Copies keep the original author by default, so the tester can submit
// them; an explicit retester overrides it.
func TestCreateRetestAuthorship(t *testing.T) {
	s, _ := srcFixture(t)
	if err := s.CreateRetest(Engagement{ID: "rt1", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	ref, _ := s.Finding("rt1", "F-001-sql-injection")
	if ref.F.Meta.Author != "alice" {
		t.Fatalf("author %q", ref.F.Meta.Author)
	}
	if err := s.db.AddUser(uCarol); err != nil { // the retester is an account
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt2", Name: "RT"}, eng, []string{"F-001-sql-injection", "F-001-sql-injection"}, "carol", uDora); err != nil {
		t.Fatal(err)
	}
	ref, _ = s.Finding("rt2", "F-001-sql-injection")
	if ref.F.Meta.Author != "carol" {
		t.Fatalf("assigned author %q", ref.F.Meta.Author)
	}
}

func TestRetestLeavesSourceUntouched(t *testing.T) {
	s, dir := srcFixture(t)
	src := filepath.Join(dir, "engagements", eng)
	approve(t, s, eng, "F-002-xss")
	approve(t, s, eng, "F-003-csrf")
	before := treeHash(t, src)
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection", "F-002-xss", "F-003-csrf"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	after := treeHash(t, src)
	if len(before) != len(after) {
		t.Fatal("file count changed")
	}
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("%s changed", p)
		}
	}
}

func TestRetestOfRetest(t *testing.T) {
	s, _ := srcFixture(t)
	s.CreateRetest(Engagement{ID: "rt1", Name: "RT1"}, eng, []string{"F-001-sql-injection"}, "", uDora)
	if err := s.SetRetestResult("rt1", "F-001-sql-injection", "not_fixed", uDora); err != nil {
		t.Fatal(err)
	}
	// the copy is a draft: a retest of the retest waits for its approval
	if err := s.CreateRetest(Engagement{ID: "rt2", Name: "RT2"}, "rt1", []string{"F-001-sql-injection"}, "", uDora); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("a draft copy was retested: %v", err)
	}
	approve(t, s, "rt1", "F-001-sql-injection")
	if err := s.CreateRetest(Engagement{ID: "rt2", Name: "RT2"}, "rt1", []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	ref, _ := s.Finding("rt2", "F-001-sql-injection")
	if r := ref.F.Meta.Retest; r == nil || r.Source != "rt1/F-001-sql-injection" || r.Result != "" {
		t.Fatalf("retest %+v", r)
	}
}

func TestCreateRetestValidation(t *testing.T) {
	s, dir := srcFixture(t)
	before := last(t, dir, "%H")
	cases := []struct {
		e    Engagement
		src  string
		dirs []string
	}{
		{Engagement{ID: eng, Name: "dup"}, eng, []string{"F-001-sql-injection"}},
		{Engagement{ID: "../x", Name: "bad"}, eng, []string{"F-001-sql-injection"}},
		{Engagement{ID: "rt", Name: "empty"}, eng, nil},
		{Engagement{ID: "rt", Name: "missing"}, eng, []string{"F-009-nope"}},
		{Engagement{ID: "rt", Name: "nosrc"}, "nope", []string{"F-001-sql-injection"}},
		{Engagement{ID: "rt", Name: ""}, eng, []string{"F-001-sql-injection"}},
	}
	for _, c := range cases {
		if err := s.CreateRetest(c.e, c.src, c.dirs, "", uDora); err == nil {
			t.Errorf("%s accepted", c.e.Name)
		}
	}
	if last(t, dir, "%H") != before {
		t.Fatal("commit made")
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", "rt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("partial engagement left behind")
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uAlice); err == nil {
		t.Fatal("pentester created a retest")
	}
}

// A finding is named as on every page ("1", "001", its ID, its folder): the
// copy lands in a folder of the finding's own name, linked to it, and two
// spellings of one finding make one copy.
func TestCreateRetestByAnySpelling(t *testing.T) {
	s, dir := srcFixture(t)
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"1"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	refs, err := s.ListFindings("rt")
	if err != nil || len(refs) != 1 || refs[0].Dir != "F-001-sql-injection" {
		t.Fatalf("copies %+v %v", refs, err)
	}
	if r := refs[0].F.Meta.Retest; r == nil || r.Source != eng+"/F-001-sql-injection" {
		t.Fatalf("link %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", "rt", "findings", "1")); err == nil {
		t.Fatal("a folder named after the caller's string")
	}
	if err := s.CreateRetest(Engagement{ID: "rt2", Name: "RT"}, eng, []string{"001", "F-001-sql-injection", "F-001"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if refs, _ := s.ListFindings("rt2"); len(refs) != 1 || refs[0].Dir != "F-001-sql-injection" {
		t.Fatalf("copies of one finding: %+v", refs)
	}
	if got := logOf(t, filepath.Join(dir, "engagements", "rt2"), "%s"); got != "engagement rt2: retest of 2026-11-acme (1 findings)" {
		t.Fatalf("commit %q", got)
	}
}

// Q11: only complete and reported findings are retested. A draft and a
// finding in verification are refused by name, and nothing is written.
func TestCreateRetestOnlyCompleteAndReported(t *testing.T) {
	s, dir := srcFixture(t)
	refuse := func(what string) {
		t.Helper()
		err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection", "F-002-xss"}, "", uDora)
		if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "F-002") || !strings.Contains(err.Error(), what) {
			t.Fatalf("%s: err %v", what, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "engagements", "rt")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: the retest was written", what)
		}
		if st, _ := s.db.State("rt", "F-001"); st.RetestSource != "" {
			t.Fatalf("%s: a link was left: %+v", what, st)
		}
	}
	refuse("draft")
	s.SetReviewers(eng, "F-002-xss", []string{"bob"}, uAlice)
	s.UpdateSeverity(eng, "F-002-xss", "high", "", alice)
	if err := s.Transition(eng, "F-002-xss", workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	refuse("verification")
	if err := s.Transition(eng, "F-001-sql-injection", workflow.Report, "", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatalf("a reported finding: %v", err)
	}
}

// The retest's own values are held to the rules of an engagement's
// settings, and the retester is an account that can sign in: nothing is
// written for a date that is none, an end before the start, a client of two
// lines, a name nobody has, or a disabled account.
func TestCreateRetestChecksValuesAndRetester(t *testing.T) {
	s, dir := srcFixture(t)
	for _, u := range []config.User{{Username: "carol", Role: "reviewer"}, {Username: "gone", Role: "pentester", Disabled: true}} {
		if err := s.db.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	fd := []string{"F-001-sql-injection"}
	cases := []struct {
		what     string
		e        Engagement
		assignee string
		want     string
	}{
		{"date", Engagement{ID: "rt", Name: "RT", Start: "tomorrow"}, "", "dates are YYYY-MM-DD"},
		{"order", Engagement{ID: "rt", Name: "RT", Start: "2027-02-01", End: "2027-01-01"}, "", "the end is before the start"},
		{"client", Engagement{ID: "rt", Name: "RT", Client: "ACME\nGmbH"}, "", "client must be one line"},
		{"unknown", Engagement{ID: "rt", Name: "RT"}, "nobody", "unknown retester nobody"},
		{"disabled", Engagement{ID: "rt", Name: "RT"}, "gone", "retester gone is disabled"},
	}
	for _, c := range cases {
		err := s.CreateRetest(c.e, eng, fd, c.assignee, uDora)
		if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v", c.what, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "engagements", "rt")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: the retest was written", c.what)
		}
		if st, _ := s.db.State("rt", "F-001"); st.RetestSource != "" {
			t.Fatalf("%s: a link was left: %+v", c.what, st)
		}
		if m, _ := s.db.Members("rt"); len(m) != 0 {
			t.Fatalf("%s: a team was left: %v", c.what, m)
		}
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT", Start: "2027-01-01", End: "2027-02-01"}, eng, fd, "carol", uDora); err != nil {
		t.Fatal(err)
	}
}

func TestSetRetestResult(t *testing.T) {
	s, dir := srcFixture(t)
	s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora)
	before := last(t, dir, "%H")
	if err := s.SetRetestResult("rt", "F-001-sql-injection", "fixed", uDora); err != nil {
		t.Fatal(err)
	}
	if last(t, dir, "%H") != before {
		t.Fatal("retest result made a commit (it is workflow state)")
	}
	ref, _ := s.Finding("rt", "F-001-sql-injection")
	if ref.F.Meta.Retest.Result != "fixed" || ref.F.Meta.Retest.Source != eng+"/F-001-sql-injection" {
		t.Fatalf("retest %+v", ref.F.Meta.Retest)
	}
	for _, r := range []string{"risk_accepted", "not_retested"} {
		if err := s.SetRetestResult("rt", "F-001-sql-injection", r, uDora); err != nil {
			t.Fatalf("%s: %v", r, err)
		}
		if ref, _ := s.Finding("rt", "F-001-sql-injection"); ref.F.Meta.Retest.Result != r {
			t.Fatalf("%s: stored %q", r, ref.F.Meta.Retest.Result)
		}
	}
	if err := s.SetRetestResult("rt", "F-001-sql-injection", "maybe", uDora); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "retest result must be fixed, partially_fixed, not_fixed, risk_accepted or not_retested") {
		t.Fatalf("err %v", err)
	}
	if err := s.SetRetestResult(eng, "F-002-xss", "fixed", uDora); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("non-retest err %v", err)
	}
}
