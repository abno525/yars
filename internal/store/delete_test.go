package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/workflow"
)

// doomed is srcFixture's engagement with one of everything a deletion takes:
// evidence, chat, a lead, an issued report, contacts, test accounts and a
// brand. It is archived. "other" stands beside it with a finding and evidence
// of its own.
func doomed(t *testing.T) (*Store, string) {
	t.Helper()
	s, dir := srcFixture(t)
	withEvidence(t, s, "F-002-xss", "cap.pcap")
	addIssue(t, s, draftIssue("0.1", 0))
	brand := filepath.Join(dir, ".yars", "brands", "acme.yaml")
	if err := errors.Join(os.MkdirAll(filepath.Dir(brand), 0o755), os.WriteFile(brand, []byte("name: ACME\n"), 0o644)); err != nil {
		t.Fatal(err)
	}
	if err := s.repo.Commit([]string{".yars/brands/acme.yaml"}, "brand", alice); err != nil {
		t.Fatal(err)
	}
	s.Invalidate("")
	e, err := s.Engagement(eng)
	if err != nil {
		t.Fatal(err)
	}
	e.Brand, e.Start, e.End = "acme", "2026-11-02", "2026-11-13"
	_, noteErr := s.CreateNote(eng, "A lead", "10.0.0.1", "open", "look here", uDora)
	if err := errors.Join(s.UpdateEngagement(e, uDora), noteErr,
		s.AddMembers(eng, []string{"alice"}, uDora),
		s.UpdateContacts(eng, []db.Contact{{Name: "Zoe"}}, ContactList.Hash(nil), uDora),
		s.UpdateTestAccounts(eng, []db.TestAccount{{Account: "test-user"}}, TestAccountList.Hash(nil), uDora),
		s.CreateEngagement(Engagement{ID: "other", Name: "Other"}, alice)); err != nil {
		t.Fatal(err)
	}
	joins(t, s, "other", "alice")
	ref, err := s.CreateFinding("other", "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile("other", ref.Dir, "o.pcap", bytes.NewReader(fileOf(pcapHead, 3000)), m17Pen); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(s.SyncPointers(), s.Archive(eng, uDora), s.SyncPointers()); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

// as answers u, as the website does for the account that is signed in.
func as(u config.User) func() (config.User, error) {
	return func() (config.User, error) { return u, nil }
}

func archivedAt(t *testing.T, s *Store) string {
	t.Helper()
	m, err := s.EngMeta(eng)
	if err != nil || !m.Archived {
		t.Fatalf("not archived: %+v %v", m, err)
	}
	return m.ArchivedAt
}

func deleteEng(t *testing.T, s *Store) error {
	t.Helper()
	return s.DeleteEngagement(eng, archivedAt(t, s), as(uDora))
}

// holds is all that engagement id has: its HEAD, its files and evidence and
// issued reports by name and size, how many rows each table has of it, and its
// findings as they read. Two equal ones are the same engagement.
func holds(t *testing.T, s *Store, dir, id string) string {
	t.Helper()
	var b strings.Builder
	h, _ := gitrepo.ReadHead(filepath.Join(dir, "engagements", id))
	fmt.Fprintf(&b, "HEAD %s\n", h)
	for _, root := range []string{"engagements/" + id, evidenceRoot + "/" + id, issuedRoot + "/" + id} {
		filepath.WalkDir(filepath.Join(dir, filepath.FromSlash(root)), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			if fi, err := d.Info(); err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(dir, p)
				fmt.Fprintf(&b, "%s %d\n", rel, fi.Size())
			}
			return nil
		})
	}
	b.WriteString(rowsHeld(t, s, id))
	if refs, err := s.ListFindings(id); err == nil {
		for _, r := range refs {
			fmt.Fprintf(&b, "%s %s\n", r.Dir, r.F.Meta.Status)
		}
	}
	return b.String()
}

// rowsHeld counts id's rows by table, without what a deletion keeps.
func rowsHeld(t *testing.T, s *Store, id string) string {
	t.Helper()
	rows, err := s.db.Query(`SELECT m.name FROM sqlite_master m, pragma_table_info(m.name) c WHERE m.type = 'table' AND c.name = 'eng'
		AND m.name NOT IN ('ai_usage', 'changes_eng', 'deleted_engagements') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	if len(tables) < 15 {
		t.Fatalf("tables %v", tables)
	}
	var b strings.Builder
	for _, table := range tables {
		var n int
		if err := s.db.QueryRow("SELECT count(*) FROM "+table+" WHERE eng = ?", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			fmt.Fprintf(&b, "%s: %d\n", table, n)
		}
	}
	return b.String()
}

// whole checks that nothing of a deletion happened.
func whole(t *testing.T, s *Store, dir, what, before, head string) {
	t.Helper()
	if got := holds(t, s, dir, eng); got != before {
		t.Errorf("%s: the engagement was\n%s\nand is\n%s", what, before, got)
	}
	if _, gone, err := s.db.DeletedEngagement(eng); gone || err != nil {
		t.Errorf("%s: a record %v %v", what, gone, err)
	}
	if now := git(t, dir, "rev-parse", "HEAD"); now != head {
		t.Errorf("%s: a commit in main: %s", what, mainLast(t, dir, "%s"))
	}
	if s.there(asideDir(eng)) {
		t.Errorf("%s: a folder is aside", what)
	}
	if l := auditOf(t, s, "eng.delete"); len(l) != 0 {
		t.Errorf("%s: audited %+v", what, l)
	}
}

// gone checks that the engagement is deleted to the last file and row.
func gone(t *testing.T, s *Store, dir, what string) {
	t.Helper()
	for _, p := range []string{engDir(eng), asideDir(eng), evidenceDir(eng), issuedDir(eng)} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(p))); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %s is there: %v", what, p, err)
		}
	}
	if rows := rowsHeld(t, s, eng); rows != "" {
		t.Errorf("%s: rows left:\n%s", what, rows)
	}
	if r, ok, err := s.db.DeletedEngagement(eng); err != nil || !ok || r.Finished == "" {
		t.Errorf("%s: record %+v %v %v", what, r, ok, err)
	}
	if links, err := s.repo.Gitlinks("HEAD", "engagements"); err != nil || links[eng] != "" {
		t.Errorf("%s: main names it: %v %v", what, links, err)
	}
	if gm := git(t, dir, "show", "HEAD:.gitmodules"); strings.Contains(gm, eng) {
		t.Errorf("%s: .gitmodules:\n%s", what, gm)
	}
	// the test's folder ignores no .yars/evidence
	if st := git(t, dir, "status", "--porcelain", "--untracked-files=no"); st != "" {
		t.Errorf("%s: main is not clean:\n%s", what, st)
	}
	if es, err := s.ListEngagements(); err != nil || slices.ContainsFunc(es, func(e Engagement) bool { return e.ID == eng }) {
		t.Errorf("%s: listed: %+v %v", what, es, err)
	}
}

// The list of engagements counts without the withdrawn findings; the record of
// a deleted one does too, while the audit log names all that went.
func TestDeletedCountWithoutWithdrawn(t *testing.T) {
	s, _ := doomed(t)
	if err := errors.Join(s.Unarchive(eng, uDora), s.Withdraw(eng, "F-002-xss", WithdrawAs{Type: "other"}, "x", uDora, nil), s.Archive(eng, uDora)); err != nil {
		t.Fatal(err)
	}
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	if r, _, err := s.db.DeletedEngagement(eng); err != nil || r.Findings != 2 {
		t.Errorf("record %+v %v", r, err)
	}
	if l := auditOf(t, s, "eng.delete"); len(l) != 1 || !strings.HasPrefix(l[0].Detail, "3 findings") {
		t.Errorf("audit %+v", l)
	}
}

// The findings are counted by the status the pages show: one that every
// reviewer signed off is not in verification there.
func TestHoldingsShown(t *testing.T) {
	s, _, fd := ready(t)
	if err := errors.Join(s.Transition(eng, fd, workflow.Submit, "", uAlice), s.Transition(eng, fd, workflow.Clear, "", uBob)); err != nil {
		t.Fatal(err)
	}
	if h, err := s.Holdings(eng); err != nil || h.Findings != 1 || h.Shown[workflow.SignedOff] != 1 || h.Shown["verification"] != 0 {
		t.Fatalf("holdings %+v %v", h, err)
	}
}

func TestDeleteEngagement(t *testing.T) {
	s, dir := doomed(t)
	rec := &recorder{}
	s.OnEvent(rec.add)
	var told []Change
	s.OnChange(func(c Change) { told = append(told, c) })
	other, head := holds(t, s, dir, "other"), git(t, dir, "rev-parse", "HEAD")
	last := git(t, filepath.Join(dir, "engagements", eng), "rev-parse", "--short=7", "HEAD")
	if h, err := s.Holdings(eng); err != nil || h.Findings != 3 || h.Shown["complete"] != 1 || h.Shown["draft"] != 2 || h.Attachments != 1 || h.Bytes != 5000 || h.Issued != 1 {
		t.Errorf("holdings %+v %v", h, err)
	}
	if err := s.DeleteEngagement(eng, archivedAt(t, s), as(withToken(uDora, 12))); err != nil {
		t.Fatal(err)
	}
	gone(t, s, dir, "after it")
	r, _, _ := s.db.DeletedEngagement(eng)
	if r.Type != "pentest" || r.Source != "" || r.Starts != "2026-11-02" || r.Ends != "2026-11-13" || r.Findings != 3 || r.Reported != 0 || r.DeletedBy != "dora" {
		t.Errorf("record %+v", r)
	}
	want := db.AuditEntry{Actor: "dora", Action: "eng.delete", Target: eng, Detail: "3 findings · 1 attachment · 0.0 MB · 1 issued report · last commit " + last}
	if l := auditOf(t, s, "eng.delete"); len(l) != 1 || l[0] != want {
		t.Errorf("audit %+v, want %+v", l, want)
	}
	if got := git(t, dir, "log", "--format=%an|%s", head+"..HEAD"); got != "yars|engagement "+eng+": delete" {
		t.Errorf("commits in main:\n%s", got)
	}
	if k := rec.kinds(); !slices.Equal(k, []string{EventEngDeleted}) {
		t.Fatalf("events %v", k)
	}
	if e := rec.last(EventEngDeleted); e.Eng != eng || e.Actor != "dora" || e.Token != 12 || e.Type != "pentest" || e.Count != 3 || e.Title != "" {
		t.Errorf("event %+v", e)
	}
	if !slices.Equal(told, []Change{{Eng: eng, Kind: ChangeContent}}) {
		t.Errorf("told %+v", told)
	}
	if got := holds(t, s, dir, "other"); got != other {
		t.Errorf("the other engagement was\n%s\nand is\n%s", other, got)
	}
	if _, err := os.Stat(filepath.Join(dir, ".yars", "brands", "acme.yaml")); err != nil {
		t.Errorf("the brand: %v", err)
	}
	if err := s.SyncPointers(); err != nil {
		t.Fatal(err)
	}
	if n := git(t, dir, "rev-list", "--count", head+"..HEAD"); n != "1" {
		t.Errorf("%s commits after a sync", n)
	}
	if st := s.LockStates(); len(st) != 0 {
		t.Errorf("locks held: %+v", st)
	}
	// a second one, from a page that is still open
	if err := s.DeleteEngagement(eng, r.DeletedAt, as(uDora)); !errors.Is(err, ErrNotFound) {
		t.Errorf("twice: %v", err)
	}
}

// Every account of the simple workflow has a director's rights.
func TestDeleteEngagementSimple(t *testing.T) {
	s, dir, _ := simpleDraft(t)
	if err := s.Archive(eng, sBen); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEngagement(eng, archivedAt(t, s), as(sBen)); err != nil {
		t.Fatal(err)
	}
	gone(t, s, dir, "simple")
}

// internal/db keeps the webhook deliveries of the deletion itself and names
// their event on its own, since it does not import this package.
func TestDeletedEventIsWhatTheDatabaseKeeps(t *testing.T) {
	s, _ := doomed(t)
	hook, err := s.db.AddWebhook(db.Webhook{URL: "https://a.test/", Events: []string{EventEngDeleted}, SecretEnc: "x", Enabled: true, AllEngs: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{EventEngDeleted, EventEngArchived} {
		if _, err := s.db.EnqueueDelivery(hook, kind, `{"engagement":"`+eng+`"}`, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	s.FinishDeletes() // with its sweep
	if l, err := s.db.Deliveries(hook, 10); err != nil || len(l) != 1 || l[0].Event != EventEngDeleted {
		t.Errorf("deliveries %+v %v", l, err)
	}
}

func TestDeleteRefused(t *testing.T) {
	s, dir := doomed(t)
	rec := &recorder{}
	s.OnEvent(rec.add)
	at, before, head := archivedAt(t, s), holds(t, s, dir, eng), git(t, dir, "rev-parse", "HEAD")
	boom := errors.New("signed out")
	isDenied := func(err error) bool { return denied(err) && err.Error() == "only a director can delete an engagement" }
	is := func(want error) func(error) bool { return func(err error) bool { return errors.Is(err, want) } }
	for _, tc := range []struct {
		what, eng, at string
		who           func() (config.User, error)
		ok            func(error) bool
	}{
		{"a pentester", eng, at, as(uAlice), isDenied},
		{"a reviewer", eng, at, as(uBob), isDenied},
		{"an admin who is no director", eng, at, as(uAdmin), isDenied},
		{"another archive", eng, "2020-01-01T00:00:00Z", as(uDora), is(ErrArchivedAgain)},
		{"no archive time", eng, "", as(uDora), is(ErrArchivedAgain)},
		{"an account that is gone", eng, at, func() (config.User, error) { return config.User{}, boom }, is(boom)},
		{"an unknown ID", "nope", at, as(uDora), is(ErrNotFound)},
		{"no ID", "", at, as(uDora), is(ErrNotFound)},
		{"a path", "../engagements", at, as(uDora), is(ErrNotFound)},
		{"not archived", "other", "", as(uDora), is(ErrNotArchived)},
	} {
		if err := s.DeleteEngagement(tc.eng, tc.at, tc.who); !tc.ok(err) {
			t.Errorf("%s: %v", tc.what, err)
		}
		whole(t, s, dir, tc.what, before, head)
	}
	if err := New(s.repo, s.Config(), nil).DeleteEngagement(eng, at, as(uDora)); !errors.Is(err, ErrNoDB) {
		t.Errorf("without a database: %v", err)
	}
	whole(t, s, dir, "without a database", before, head)
	if _, err := s.Engagement("other"); err != nil || len(rec.kinds()) != 0 {
		t.Errorf("the other: %v, events %v", err, rec.kinds())
	}
}

// waitFor returns once n wait for the lock of repo ("" is main).
func waitFor(t *testing.T, s *Store, repo string, n int) {
	t.Helper()
	for range 30000 {
		if slices.ContainsFunc(s.LockStates(), func(l LockState) bool { return l.Eng == repo && l.Waiting >= n }) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("nobody waits for %q: %+v", repo, s.LockStates())
}

// The account is asked once the lock is free: a push can hold it for minutes,
// and the director may be none any more.
func TestDeleteAsksTheAccountUnderTheLock(t *testing.T) {
	s, dir := doomed(t)
	at, before, head := archivedAt(t, s), holds(t, s, dir, eng), git(t, dir, "rev-parse", "HEAD")
	unlock := s.LockEngagement(eng)
	asked, done := make(chan bool, 1), make(chan error, 1)
	go func() {
		done <- s.DeleteEngagement(eng, at, func() (config.User, error) { asked <- true; return uBob, nil })
	}()
	waitFor(t, s, eng, 1)
	if len(asked) != 0 {
		t.Error("asked before the lock was free")
	}
	unlock()
	if err := <-done; !denied(err) || len(asked) != 1 {
		t.Errorf("%v, asked %d times", err, len(asked))
	}
	whole(t, s, dir, "a reviewer by then", before, head)
}

var errStop = errors.New("the server stopped")

// stopBefore makes the deletion stop before step, as a killed server.
func stopBefore(s *Store, step string) {
	s.deleteHook = func(at string) error {
		if at == step {
			return errStop
		}
		return nil
	}
}

func TestDeleteStopped(t *testing.T) {
	for _, step := range []string{"record", "main", "files", "finished"} {
		t.Run(step, func(t *testing.T) {
			s, dir := doomed(t)
			at, before, other, head := archivedAt(t, s), holds(t, s, dir, eng), holds(t, s, dir, "other"), git(t, dir, "rev-parse", "HEAD")
			stopBefore(s, step)
			if err := deleteEng(t, s); (step == "record") != errors.Is(err, errStop) {
				t.Fatalf("stopped: %v", err)
			}
			if there := s.there(evidenceDir(eng)); there != (step != "finished") {
				t.Errorf("evidence there: %v", there)
			}
			s2, out := restarted(t, s)
			s2.FinishDeletes()
			msg := "a deletion that a stop cut off is finished"
			if step == "record" {
				msg = "a deletion that a stop cut off before it deleted anything is undone"
				whole(t, s2, dir, "undone", before, head)
				if archivedAt(t, s2) != at {
					t.Error("another archive time")
				}
				if b := evidenceOf(t, s2, eng, "F-002-xss", "cap.pcap"); len(b) != 5000 {
					t.Errorf("evidence of %d bytes", len(b))
				}
				if _, _, err := s2.IssueFile(eng, "0.1"); err != nil {
					t.Errorf("the issued report: %v", err)
				}
				if st := git(t, filepath.Join(dir, "engagements", eng), "status", "--porcelain"); st != "" {
					t.Errorf("not clean:\n%s", st)
				}
			} else {
				gone(t, s2, dir, "finished")
			}
			if l := out.With(msg); len(l) != 1 || l[0].Str("eng") != eng || len(out.Records()) != 1 {
				t.Errorf("logged:\n%s", out.Text())
			}
			if got := holds(t, s2, dir, "other"); got != other {
				t.Errorf("the other engagement was\n%s\nand is\n%s", other, got)
			}
			now := git(t, dir, "rev-parse", "HEAD")
			s3, out := restarted(t, s)
			s3.FinishDeletes()
			if len(out.Records()) != 0 || git(t, dir, "rev-parse", "HEAD") != now {
				t.Errorf("a second start did something:\n%s", out.Text())
			}
		})
	}
}

func breakAudit(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteTransactionFails(t *testing.T) {
	s, dir := doomed(t)
	before, head := holds(t, s, dir, eng), git(t, dir, "rev-parse", "HEAD")
	breakAudit(t, s)
	if err := deleteEng(t, s); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("err %v", err)
	}
	whole(t, s, dir, "the transaction failed", before, head)
	// an engagement that can be used as before
	if _, err := s.db.Exec("DROP TRIGGER boom"); err != nil {
		t.Fatal(err)
	}
	if err := s.Unarchive(eng, uDora); err != nil {
		t.Error(err)
	}
	if _, err := s.CreateFinding(eng, "CSP", alice); err != nil {
		t.Error(err)
	}
}

// putBackByHand is what a person does with a copy of a deleted engagement:
// the folder and main as it was before.
func putBackByHand(t *testing.T, dir, from, head string) {
	t.Helper()
	if err := os.CopyFS(filepath.Join(dir, "engagements", eng), os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "reset", "-q", "--hard", head)
}

func TestDeleteAgain(t *testing.T) {
	s, dir := doomed(t)
	head := git(t, dir, "rev-parse", "HEAD")
	saved := filepath.Join(t.TempDir(), "copy")
	if err := os.CopyFS(saved, os.DirFS(filepath.Join(dir, "engagements", eng))); err != nil {
		t.Fatal(err)
	}
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	old, _, _ := s.db.DeletedEngagement(eng)
	putBackByHand(t, dir, saved, head)
	s, out := restarted(t, s)
	before := holds(t, s, dir, eng)
	s.FinishDeletes()
	if got := holds(t, s, dir, eng); got != before {
		t.Fatalf("a folder with files was touched: was\n%s\nis\n%s", before, got)
	}
	if l := out.With("the deletion of an engagement is not finished; the daily run and the next start try again"); len(l) != 1 || !strings.Contains(l[0].Str("err"), "is there again; nothing of it is removed") {
		t.Errorf("logged:\n%s", out.Text())
	}
	// the transaction fails: whole, and the old record as it was
	breakAudit(t, s)
	if err := deleteEng(t, s); err == nil {
		t.Fatal("deleted without an audit line")
	}
	if got, _, _ := s.db.DeletedEngagement(eng); got != old {
		t.Errorf("record %+v, was %+v", got, old)
	}
	if got := holds(t, s, dir, eng); got != before {
		t.Errorf("after the failure: was\n%s\nis\n%s", before, got)
	}
	if _, err := s.db.Exec("DROP TRIGGER boom"); err != nil {
		t.Fatal(err)
	}
	// for the director it is an archived engagement
	if archivedAt(t, s) != old.DeletedAt {
		t.Error("the archive time is not the record's")
	}
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	gone(t, s, dir, "again")
	if rs, err := s.db.DeletedEngagements(); err != nil || len(rs) != 1 {
		t.Errorf("records %+v %v", rs, err)
	}
	if l := auditOf(t, s, "eng.delete"); len(l) != 2 {
		t.Errorf("audit %+v", l)
	}
}

// Nobody knows whether the record was written: the folder stays aside, and
// the next start, with a database that answers, puts it back. Until then the
// ID is not free.
func TestDeleteDatabaseGoneMidway(t *testing.T) {
	s, dir := newStore(t)
	p := filepath.Join(t.TempDir(), "own.db")
	d, err := db.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	s.db = d
	if err := errors.Join(s.CreateEngagement(Engagement{ID: eng, Name: "ACME"}, alice), s.Archive(eng, uDora)); err != nil {
		t.Fatal(err)
	}
	head := git(t, dir, "rev-parse", "HEAD")
	before := holds(t, s, dir, eng)
	s.deleteHook = func(step string) error {
		if step == "record" {
			d.Close()
		}
		return nil
	}
	if err := deleteEng(t, s); err == nil {
		t.Fatal("deleted without a database")
	}
	if !s.there(asideDir(eng)) || s.there(engDir(eng)) {
		t.Fatal("the folder is not aside")
	}
	if d, err = db.Open(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	lg, out := logs.NewRecorder()
	s = New(s.repo, s.Config(), d)
	s.Logger = lg
	if err := s.CreateEngagement(Engagement{ID: eng, Name: "New"}, alice); !errors.Is(err, ErrEngagementTaken) {
		t.Errorf("the ID was free: %v", err)
	}
	s.FinishDeletes()
	whole(t, s, dir, "undone", before, head)
	if len(out.Records()) != 1 {
		t.Errorf("logged:\n%s", out.Text())
	}
}

func TestDeleteMainCommitFails(t *testing.T) {
	s, dir := doomed(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	gm, _ := os.ReadFile(filepath.Join(dir, ".gitmodules"))
	lock := filepath.Join(dir, ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := deleteEng(t, s); err != nil {
		t.Fatalf("it is deleted for the user: %v", err)
	}
	if r, ok, _ := s.db.DeletedEngagement(eng); !ok || r.Finished != "" {
		t.Errorf("record %+v %v", r, ok)
	}
	if now, _ := os.ReadFile(filepath.Join(dir, ".gitmodules")); !bytes.Equal(now, gm) {
		t.Errorf(".gitmodules:\n%s", now)
	}
	if l := out.With("the deletion of an engagement is not finished; the daily run and the next start try again"); len(l) != 1 {
		t.Errorf("logged:\n%s", out.Text())
	}
	os.Remove(lock)
	s.FinishDeletes()
	gone(t, s, dir, "the lock is gone")
}

// A folder with anything in it is never removed by a start, record or not.
func TestDeleteNeverRemovesAFolderWithFiles(t *testing.T) {
	s, dir := doomed(t)
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(dir, "engagements", eng, "notes.txt")
	if err := errors.Join(os.MkdirAll(filepath.Dir(note), 0o700), os.WriteFile(note, []byte("mine"), 0o600)); err != nil {
		t.Fatal(err)
	}
	s, out := restarted(t, s)
	s.FinishDeletes()
	if b, err := os.ReadFile(note); err != nil || string(b) != "mine" {
		t.Errorf("%q %v", b, err)
	}
	if l := out.Records(); len(l) != 1 || l[0].Str("eng") != eng {
		t.Errorf("logged:\n%s", out.Text())
	}
	// an aside folder without a record does not push one with files away
	if err := os.MkdirAll(filepath.Join(dir, "engagements", DeletedPrefix+"other"), 0o700); err != nil {
		t.Fatal(err)
	}
	before := holds(t, s, dir, "other")
	s.FinishDeletes()
	if got := holds(t, s, dir, "other"); got != before {
		t.Errorf("a live engagement was\n%s\nand is\n%s", before, got)
	}
}

func TestFinishDeletesLeavesOneInProgress(t *testing.T) {
	s, dir := doomed(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	ran := false
	s.deleteHook = func(step string) error {
		if step == "files" && !ran {
			ran = true
			s.FinishDeletes()
			if len(out.Records()) != 0 || !s.there(asideDir(eng)) {
				t.Errorf("it touched a deletion in progress:\n%s", out.Text())
			}
		}
		return nil
	}
	if err := deleteEng(t, s); err != nil || !ran {
		t.Fatalf("%v, hook %v", err, ran)
	}
	gone(t, s, dir, "in the end")
	if left := s.repos.inDeletion(); len(left) != 0 {
		t.Errorf("still in progress: %v", left)
	}
}

// What waited for the lock meets the record.
func TestWritesThatWaitedForADelete(t *testing.T) {
	type write struct {
		want error
		do   func(*Store) error
	}
	for what, w := range map[string]write{
		"a new finding": {ErrArchived, func(s *Store) error { _, err := s.CreateFinding(eng, "Late", alice); return err }},
		"a save":        {ErrArchived, func(s *Store) error { return s.UpdateSection(eng, "F-002-xss", "Impact", "late", "", alice) }},
		"an issue": {ErrNotFound, func(s *Store) error {
			_, err := s.AddIssue(t.Context(), draftIssue("0.2", 1), uDora)
			return err
		}},
		"a reopening":     {ErrNotFound, func(s *Store) error { return s.Unarchive(eng, uDora) }},
		"an archive":      {ErrNotFound, func(s *Store) error { return s.Archive(eng, uDora) }},
		"another delete":  {ErrNotFound, func(s *Store) error { return deleteAt(s) }},
		"an engagement":   {ErrEngagementTaken, func(s *Store) error { return s.CreateEngagement(Engagement{ID: eng, Name: "New"}, alice) }},
		"a purge of file": {ErrArchived, func(s *Store) error { return s.PurgeEvidence(eng, "F-002-xss", "cap.pcap", uDora) }},
	} {
		t.Run(what, func(t *testing.T) {
			s, dir := doomed(t)
			rec := &recorder{}
			s.OnEvent(rec.add)
			at := archivedAt(t, s)
			late := make(chan error, 1)
			// before the folder is moved away: the call finds the engagement and
			// then waits for the deletion's lock
			err := s.DeleteEngagement(eng, at, func() (config.User, error) {
				go func() { late <- w.do(s) }()
				waitFor(t, s, eng, 1)
				return uDora, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got := <-late
			if !errors.Is(got, w.want) && !(w.want == ErrArchived && errors.Is(got, ErrNotFound)) {
				t.Errorf("%v, want %v", got, w.want)
			}
			gone(t, s, dir, what)
			if l, _ := s.db.AuditLog(1); len(l) != 1 || l[0].Action != "eng.delete" {
				t.Errorf("audited after the deletion: %+v", l)
			}
			if k := rec.kinds(); !slices.Equal(k, []string{EventEngDeleted}) {
				t.Errorf("events %v", k)
			}
		})
	}
}

// deleteAt deletes with the archive time as it is now.
func deleteAt(s *Store) error {
	m, err := s.EngMeta(eng)
	return errors.Join(err, s.DeleteEngagement(eng, m.ArchivedAt, as(uDora)))
}

// A write that takes no lock asks inside its transaction.
func TestContactsAfterADelete(t *testing.T) {
	s, dir := doomed(t)
	var err error
	s.deleteHook = func(step string) error {
		if step == "main" {
			err = s.db.TxFor(eng, func(tx *db.Tx) error { return archivedIn(tx, eng) })
		}
		return nil
	}
	if derr := deleteEng(t, s); derr != nil {
		t.Fatal(derr)
	}
	if !errors.Is(err, ErrArchived) {
		t.Errorf("a write in the middle: %v", err)
	}
	if err := s.UpdateContacts(eng, []db.Contact{{Name: "Late"}}, ContactList.Hash(nil), uDora); err == nil {
		t.Error("contacts saved")
	}
	gone(t, s, dir, "after them")
}

// A check that runs or waits while its engagement is deleted ends without a
// word: no run of another engagement is touched, and no event names the
// deleted one.
func TestDeleteWithAnUnfinishedCheck(t *testing.T) {
	for _, waits := range []bool{false, true} {
		t.Run(fmt.Sprintf("queued %v", waits), func(t *testing.T) {
			s, _, fd := newFinding(t)
			if err := s.CreateEngagement(Engagement{ID: "other", Name: "Other"}, alice); err != nil {
				t.Fatal(err)
			}
			joins(t, s, "other", "alice")
			var dirs []string
			for _, title := range []string{"One", "Two"} {
				ref, err := s.CreateFinding("other", title, alice)
				if err != nil {
					t.Fatal(err)
				}
				dirs = append(dirs, ref.Dir)
			}
			l := newGate()
			s.Linter = l
			start := func(id, dir string) db.CheckRun {
				t.Helper()
				run, err := s.StartCheck(id, dir, uAlice)
				if err != nil {
					t.Fatal(err)
				}
				return run
			}
			withLimit(s, 2)
			if waits { // the one slot is taken
				withLimit(s, 1)
				start("other", dirs[0])
				l.waitIn(t, 1)
			}
			doomed := start(eng, fd)
			l.waitIn(t, 1)
			if err := errors.Join(s.Archive(eng, uDora), deleteEng(t, s)); err != nil {
				t.Fatal(err)
			}
			rec := &recorder{}
			s.OnEvent(rec.add)
			run := start("other", dirs[1])
			if run.ID == doomed.ID {
				t.Errorf("run %d is given out again", run.ID)
			}
			if !waits {
				l.waitIn(t, 2)
			}
			l.release <- struct{}{} // the first one in: the doomed run, or the one it waits for
			for i := 0; s.CheckRunning(eng, "F-001") || l.inside() != 1; i++ {
				if i == 5000 {
					t.Fatal("the check of the deleted engagement does not end")
				}
				time.Sleep(time.Millisecond)
			}
			if r, err := s.db.Run(run.ID); err != nil || r.Eng != "other" || r.State != db.RunRunning || r.Error != "" {
				t.Errorf("the other engagement's run: %+v %v", r, err)
			}
			close(l.release)
			waitAll(t, s)
			if r, err := s.db.Run(run.ID); err != nil || r.State != db.RunDone {
				t.Errorf("its end: %+v %v", r, err)
			}
			for _, e := range rec.evs {
				if e.Eng != "other" {
					t.Errorf("an event of the deleted engagement: %+v", e)
				}
			}
			if rows := rowsHeld(t, s, eng); rows != "" {
				t.Errorf("rows left:\n%s", rows)
			}
		})
	}
}

// An upload has its temporary file before it asks for the lock. Whatever it
// makes in the evidence folder is gone with the next run.
func TestUploadDuringADelete(t *testing.T) {
	s, dir := doomed(t)
	arrived, release, up := make(chan struct{}, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := s.AddFile(eng, "F-002-xss", "late.pcap", io.MultiReader(bytes.NewReader(fileOf(pcapHead, 5000)), gate{arrived, release}), uDora)
		up <- err
	}()
	<-arrived
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	// as an upload that made the folder after the deletion removed it
	if err := s.root.MkdirAll(evidenceDir(eng), 0o700); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-up; err == nil {
		t.Fatal("stored in a deleted engagement")
	}
	s.FinishDeletes()
	gone(t, s, dir, "after the upload")
}

func TestDeleteFilesFail(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes any file")
	}
	s, dir := doomed(t)
	p := filepath.Join(dir, ".yars", "issued", eng)
	if err := os.Chmod(p, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(p, 0o700)
	if err := deleteEng(t, s); err != nil {
		t.Fatalf("it is deleted for the user: %v", err)
	}
	if r, ok, _ := s.db.DeletedEngagement(eng); !ok || r.Finished != "" {
		t.Errorf("record %+v %v", r, ok)
	}
	if s.there(asideDir(eng)) || s.there(evidenceDir(eng)) {
		t.Error("the other files were not tried")
	}
	if l, err := CheckIssued(dir, s.db); err != nil || len(l) != 0 {
		t.Errorf("a check names its issued files: %v %v", l, err)
	}
	if err := os.Chmod(p, 0o700); err != nil {
		t.Fatal(err)
	}
	s.FinishDeletes()
	gone(t, s, dir, "the right is back")
}

func TestDeleteWaitsForTheLock(t *testing.T) {
	s, dir := doomed(t)
	done := make(chan error, 1)
	unlock := s.LockEngagement(eng)
	go func() { done <- s.DeleteEngagement(eng, archivedAt(t, s), as(uDora)) }()
	waitFor(t, s, eng, 1)
	if !s.there(engDir(eng)) {
		t.Error("the folder went while another change held the engagement")
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	gone(t, s, dir, "after the other change")
}

// The findings are counted before the main lock is asked for: that one holds
// up every other engagement.
func TestDeleteCountsWithoutTheMainLock(t *testing.T) {
	s, dir := doomed(t)
	unlock := s.LockMain()
	asked, done := make(chan bool, 1), make(chan error, 1)
	at := archivedAt(t, s)
	go func() {
		done <- s.DeleteEngagement(eng, at, func() (config.User, error) { asked <- true; return uDora, nil })
	}()
	waitFor(t, s, "", 1)
	if len(asked) != 1 || !s.there(engDir(eng)) {
		t.Errorf("asked %d times, folder %v", len(asked), s.there(engDir(eng)))
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	gone(t, s, dir, "after the wait")
}

func TestDeletedIDNotUsedAgain(t *testing.T) {
	s, dir := doomed(t)
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	canReview(t, s, "other", "bob")
	approve(t, s, "other", "F-001-xss")
	head := git(t, dir, "rev-parse", "HEAD")
	_, newErr := s.NewEngagement(Engagement{ID: eng, Name: "New"}, nil, uDora)
	for what, err := range map[string]error{
		"created": s.CreateEngagement(Engagement{ID: eng, Name: "New"}, alice),
		"new":     newErr,
		"retest":  s.CreateRetest(Engagement{ID: eng, Name: "New"}, "other", []string{"F-001-xss"}, "", uDora),
	} {
		if !errors.Is(err, ErrEngagementTaken) {
			t.Errorf("%s: %v", what, err)
		}
	}
	gone(t, s, dir, "refused")
	if now := git(t, dir, "rev-parse", "HEAD"); now != head {
		t.Errorf("a commit: %s", mainLast(t, dir, "%s"))
	}
	if is, err := s.IDDeleted(eng); err != nil || !is {
		t.Errorf("IDDeleted: %v %v", is, err)
	}
	if is, err := s.IDDeleted("other"); err != nil || is {
		t.Errorf("IDDeleted of a live one: %v %v", is, err)
	}
}

// A retest has its own copies and its own names for the evidence.
func TestRetestOutlivesItsSource(t *testing.T) {
	s, dir, fd := newFinding(t)
	data, _ := withEvidence(t, s, fd, "cap.pcap")
	retestFirst(t, s, "rt", eng)
	if rs, err := s.DirectRetests(eng); err != nil || len(rs) != 1 || rs[0].ID != "rt" {
		t.Errorf("retests %+v %v", rs, err)
	}
	if err := errors.Join(s.SyncPointers(), s.Archive(eng, uDora)); err != nil {
		t.Fatal(err)
	}
	before := holds(t, s, dir, "rt")
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	gone(t, s, dir, "the source")
	if got := holds(t, s, dir, "rt"); got != before {
		t.Errorf("the retest was\n%s\nand is\n%s", before, got)
	}
	if !bytes.Equal(evidenceOf(t, s, "rt", fd, "cap.pcap"), data) {
		t.Error("the retest's evidence differs")
	}
	if ref, err := s.Finding("rt", fd); err != nil || ref.F.Meta.Retest == nil || ref.F.Meta.Retest.Source != eng+"/"+fd {
		t.Errorf("the copy: %+v %v", ref, err)
	}
	if err := errors.Join(s.SyncPointers(), s.Archive("rt", uDora)); err != nil {
		t.Fatal(err)
	}
	m, _ := s.EngMeta("rt")
	if err := s.DeleteEngagement("rt", m.ArchivedAt, as(uDora)); err != nil {
		t.Fatal(err)
	}
	if s.there(evidenceDir("rt")) || s.there(engDir("rt")) {
		t.Error("the retest is still there")
	}
}

// A retest that waited for the main lock finds its source deleted.
func TestRetestWhileItsSourceIsDeleted(t *testing.T) {
	s, dir := doomed(t)
	made := make(chan error, 1)
	s.deleteHook = func(step string) error {
		if step == "record" {
			// both locks are held; the retest looked at its source before
			s.root.Rename(asideDir(eng), engDir(eng))
			go func() {
				made <- s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora)
			}()
			waitFor(t, s, "", 1)
			s.root.Rename(engDir(eng), asideDir(eng))
		}
		return nil
	}
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	if err := <-made; err == nil {
		t.Fatal("a retest of a deleted engagement")
	}
	gone(t, s, dir, "the source")
	noFolder(t, dir, "rt")
	if rows := rowsHeld(t, s, "rt"); rows != "" {
		t.Errorf("rows of the retest:\n%s", rows)
	}
	noEvidenceDir(t, dir, "rt")
}

// The way from an original to the retest of its retest stays when the one in
// between is deleted: it can still hold the original picture.
func TestRetestsOfThroughADeletedOne(t *testing.T) {
	s, _, fd := newFinding(t)
	withEvidence(t, s, fd, "cap.pcap")
	retestFirst(t, s, "rt1", eng)
	retestFirst(t, s, "rt2", "rt1")
	if err := s.Archive("rt1", uDora); err != nil {
		t.Fatal(err)
	}
	m, _ := s.EngMeta("rt1")
	if err := s.DeleteEngagement("rt1", m.ArchivedAt, as(uDora)); err != nil {
		t.Fatal(err)
	}
	rs, err := s.retestsOf(eng)
	if err != nil || len(rs) != 1 || rs[0].ID != "rt2" {
		t.Errorf("retests %+v %v", rs, err)
	}
	if _, held, err := s.EvidenceHolders(eng, fd, "cap.pcap"); err != nil || !slices.Equal(idsOf(held), []string{"rt2"}) {
		t.Errorf("holders %v %v", idsOf(held), err)
	}
}

func TestFinishDeletesCostsNothing(t *testing.T) {
	s, dir := doomed(t)
	seq, _ := s.db.Seq()
	before, n := holds(t, s, dir, eng), gitrepo.Spawned()
	s.FinishDeletes()
	if got := gitrepo.Spawned(); got != n {
		t.Errorf("%d git processes", got-n)
	}
	if now, _ := s.db.Seq(); now != seq || holds(t, s, dir, eng) != before {
		t.Error("something was written")
	}
	New(s.repo, s.Config(), nil).FinishDeletes() // a clone has none
}

// Rows of a deleted engagement that came late go with the daily run.
func TestFinishDeletesSweeps(t *testing.T) {
	s, dir := doomed(t)
	if err := deleteEng(t, s); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.AddExport(db.ExportRecord{By: "bob", Eng: eng, Destination: "pdf"}); err != nil {
		t.Fatal(err)
	}
	s.FinishDeletes()
	gone(t, s, dir, "swept")
}

// A record can come from an uploaded backup: its ID is checked before it
// reaches a path.
func TestFinishDeletesChecksTheID(t *testing.T) {
	s, dir := doomed(t)
	for _, id := range []string{"..", "../evidence", ".", "a/b", ""} {
		if _, err := s.db.Exec(`INSERT INTO deleted_engagements(eng, type, source, starts, ends, findings, reported, deleted_at, deleted_by)
			VALUES (?, '', '', '', '', 0, 0, 'x', 'x')`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.finishDelete(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
	before, other := holds(t, s, dir, eng), holds(t, s, dir, "other")
	s.FinishDeletes()
	if holds(t, s, dir, eng) != before || holds(t, s, dir, "other") != other {
		t.Error("a file went")
	}
}
