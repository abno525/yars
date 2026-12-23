package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// draftIssue is version v of eng's report as a draft, made when the row after
// was the newest (0: none; they count from 1). Its time is in a zone that is
// not UTC.
func draftIssue(v string, after int64) NewIssue {
	return NewIssue{Eng: eng, Version: v, Status: IssueDraft, Note: "What changed", Commit: "c0ffee", Filename: "acme-" + v + "-draft.pdf",
		Findings: []string{"F-001", "F-003"}, Data: []byte("%PDF-1.7 " + v), After: after,
		At: time.Date(2026, 12, 14, 0, 30, 0, 0, time.FixedZone("CET", 3600))}
}

func finalIssue(v string, after int64) NewIssue {
	n := draftIssue(v, after)
	n.Status, n.Filename = IssueFinal, "acme-"+v+".pdf"
	return n
}

// asWord is n as a Word file.
func asWord(n NewIssue) NewIssue {
	n.Filename, n.Data = strings.TrimSuffix(n.Filename, ".pdf")+".docx", []byte("PK "+n.Version)
	return n
}

func addIssue(t *testing.T, s *Store, n NewIssue) db.ReportIssue {
	t.Helper()
	r, err := s.AddIssue(t.Context(), n, uDora)
	if err != nil {
		t.Fatalf("issue %s: %v", n.Version, err)
	}
	return r
}

// issuedFile is where the file name of engagement e's issued reports is on disk.
func issuedFile(dir, e, name string) string { return filepath.Join(dir, ".yars", "issued", e, name) }

// onlyIssued checks that eng has a row and a file, of the format the row
// names, for each version of want, oldest first, and nothing else.
func onlyIssued(t *testing.T, s *Store, dir, what string, want ...string) {
	t.Helper()
	is, err := s.db.Issues(eng)
	var rows, files, named []string
	for _, r := range slices.Backward(is) {
		rows = append(rows, r.Version)
		named = append(named, r.Version+filepath.Ext(r.Filename))
	}
	if err != nil || !slices.Equal(rows, want) {
		t.Errorf("%s: rows %v (%v), want %v", what, rows, err, want)
	}
	ents, err := os.ReadDir(filepath.Join(dir, ".yars", "issued", eng))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, e := range ents {
		files = append(files, e.Name())
	}
	if !slices.Equal(files, slices.Sorted(slices.Values(named))) {
		t.Errorf("%s: files %v, want %v", what, files, named)
	}
}

func TestNextIssue(t *testing.T) {
	for last, want := range map[string][2]string{
		"": {"0.1", "1.0"}, "0.1": {"0.2", "1.0"},
		"0.9": {"0.10", "1.0"}, "0.10": {"0.11", "1.0"}, // numbers, not text
		"1.0": {"1.1", "1.1"}, "1.3": {"1.4", "1.4"}, "12.9": {"12.10", "12.10"},
		// nothing follows what is no version
		"1": {}, "x.1": {}, "1.0.0": {}, "-1.0": {}, "99999999999999999999.1": {},
	} {
		if d, f := NextIssue(last); d != want[0] || f != want[1] {
			t.Errorf("after %q: draft %q, final %q, want %v", last, d, f, want)
		}
	}
}

// A version is kept as the exact file, for the service user alone, and its
// row says what the file is.
func TestAddIssue(t *testing.T) {
	s, dir, _ := ready(t)
	n := draftIssue("0.1", 0)
	sum := sha256.Sum256(n.Data)
	r := addIssue(t, s, n)
	want := db.ReportIssue{ID: r.ID, Eng: eng, Version: "0.1", Status: "draft", TS: "2026-12-13T23:30:00Z", By: "dora", Note: "What changed",
		Findings: `["F-001","F-003"]`, Commit: "c0ffee", Filename: "acme-0.1-draft.pdf", Size: 12, SHA256: hex.EncodeToString(sum[:])}
	if r != want {
		t.Errorf("returned %+v, want %+v", r, want)
	}
	if got, ok, err := s.db.Issue(eng, "0.1"); err != nil || !ok || got != want {
		t.Errorf("the row %+v %v %v, want %+v", got, ok, err, want)
	}
	p := issuedFile(dir, eng, "0.1.pdf")
	if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, n.Data) {
		t.Errorf("the file %q %v", b, err)
	}
	for name, mode := range map[string]fs.FileMode{p: 0o600, filepath.Dir(p): 0o700} {
		if fi, err := os.Stat(name); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v, want %v", name, fi, err, mode)
		}
	}
	if got, b, err := s.IssueFile(eng, "0.1"); err != nil || got != want || !bytes.Equal(b, n.Data) {
		t.Errorf("read back %+v %q %v", got, b, err)
	}
	// what a stop left under a version that has no row is nobody's
	if err := os.WriteFile(issuedFile(dir, eng, "0.2.pdf"), []byte("left"), 0o600); err != nil {
		t.Fatal(err)
	}
	addIssue(t, s, draftIssue("0.2", 1))
	if _, b, err := s.IssueFile(eng, "0.2"); err != nil || string(b) != "%PDF-1.7 0.2" {
		t.Errorf("over a file that was left: %q %v", b, err)
	}
	none := finalIssue("1.0", 2)
	none.Findings = nil
	if r := addIssue(t, s, none); r.Findings != "[]" {
		t.Errorf("no findings: %q", r.Findings)
	}
	onlyIssued(t, s, dir, "in the end", "0.1", "0.2", "1.0")
}

func TestAddIssueRefused(t *testing.T) {
	s, dir, _ := ready(t)
	addIssue(t, s, draftIssue("0.1", 0))
	admin := uBob
	admin.IsAdmin = true
	if _, err := s.AddIssue(t.Context(), draftIssue("0.2", 1), uAlice); !denied(err) || err.Error() != "only a director can issue a report" {
		t.Errorf("a pentester: %v", err)
	}
	if _, err := s.AddIssue(t.Context(), draftIssue("0.2", 1), admin); !denied(err) {
		t.Errorf("an admin who is no director: %v", err)
	}
	if _, err := New(s.repo, s.Config(), nil).AddIssue(t.Context(), draftIssue("0.2", 1), uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("without a database: %v", err)
	}
	gone := draftIssue("0.1", 0)
	gone.Eng = "nope"
	if _, err := s.AddIssue(t.Context(), gone, uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("an engagement that is not there: %v", err)
	}
	// taken says more than that the versions are not the ones read before
	for _, after := range []int64{1, 0} {
		if _, err := s.AddIssue(t.Context(), draftIssue("0.1", after), uDora); !errors.Is(err, ErrIssueTaken) {
			t.Errorf("a version that is taken, after %d: %v", after, err)
		}
	}
	other := draftIssue("0.2", 1)
	other.Status = "approved"
	for what, n := range map[string]NewIssue{"a version skipped": draftIssue("0.3", 1), "a draft's number for a final": finalIssue("0.2", 1),
		"a final's number for a draft": draftIssue("1.0", 1), "another status": other} {
		if _, err := s.AddIssue(t.Context(), n, uDora); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, note := range map[string]string{"none": "", "blank": "  ", "two lines": "a\nb", "a line separator": "a b", "too long": strings.Repeat("ü", 201),
		"not trimmed": " a", "a hidden direction": "a‮b"} {
		n := draftIssue("0.2", 1)
		n.Note = note
		if _, err := s.AddIssue(t.Context(), n, uDora); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "the change must be one line of 1–200 characters") {
			t.Errorf("%s: %v", what, err)
		}
	}
	onlyIssued(t, s, dir, "after the refusals", "0.1")

	long := draftIssue("0.2", 1)
	long.Note = strings.Repeat("ü", 200)
	addIssue(t, s, long)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddIssue(t.Context(), finalIssue("1.0", 2), uDora); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
	onlyIssued(t, s, dir, "archived", "0.1", "0.2")
}

// IssueNote is a typed change line as it is printed and stored.
func TestIssueNote(t *testing.T) {
	for in, want := range map[string]string{" First draft ": "First draft", "a‮b": "ab", strings.Repeat("x", 200) + " ": strings.Repeat("x", 200)} {
		if got, err := IssueNote(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", " \t", "‏", "a\nb", strings.Repeat("x", 201)} {
		if got, err := IssueNote(in); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

// The table in the file was made from the versions there were: with one
// issued or removed since, it would lack a row or hold one too many.
func TestAddIssueStale(t *testing.T) {
	s, dir, _ := ready(t)
	addIssue(t, s, draftIssue("0.1", 0))
	if _, err := s.AddIssue(t.Context(), finalIssue("1.0", 0), uDora); !errors.Is(err, ErrIssueStale) {
		t.Errorf("one was issued: %v", err)
	}
	onlyIssued(t, s, dir, "one was issued", "0.1")
	if err := s.RemoveIssue(eng, "0.1", uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddIssue(t.Context(), draftIssue("0.2", 1), uDora); !errors.Is(err, ErrIssueStale) {
		t.Errorf("one was removed: %v", err)
	}
	onlyIssued(t, s, dir, "one was removed")
	// the same number again is another version, with its own line and day
	addIssue(t, s, draftIssue("0.1", 0))
	if _, err := s.AddIssue(t.Context(), finalIssue("1.0", 1), uDora); !errors.Is(err, ErrIssueStale) {
		t.Errorf("one was removed and issued again: %v", err)
	}
	onlyIssued(t, s, dir, "one was removed and issued again", "0.1")
}

// The status and the retest result of a finding are in the database only, and
// their changes take no lock. They are compared with what the file was made
// from where the row is added: here they change when every other check is
// done.
func TestAddIssueSameState(t *testing.T) {
	s, dir, fd := ready(t)
	if err := errors.Join(s.Transition(eng, fd, workflow.Submit, "", uAlice), s.Transition(eng, fd, workflow.Clear, "", uBob), s.Transition(eng, fd, workflow.Approve, "", uDora)); err != nil {
		t.Fatal(err)
	}
	ref, err := s.Finding(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	n := draftIssue("0.1", 0)
	n.Refs = []FindingRef{ref}
	set := func(what string) func() error {
		return func() error {
			res, err := s.db.Exec("UPDATE finding_state SET "+what+" WHERE eng = ? AND fid = 'F-001'", eng)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return fmt.Errorf("%d rows changed: %v", n, err)
			}
			return nil
		}
	}
	for what, c := range map[string][2]string{
		"reopened":        {"status = 'verification'", "status = 'complete'"},
		"withdrawn":       {"status = 'withdrawn'", "status = 'complete'"},
		"another content": {"approved_hash = 'x'", "approved_hash = '" + ref.Full + "'"},
		"a retest result": {"retest_source = 'old/F-001', retest_result = 'fixed'", "retest_source = ''"}, // a result without a source is none
	} {
		n.Fresh = set(c[0])
		if _, err := s.AddIssue(t.Context(), n, uDora); !errors.Is(err, ErrIssueReport) {
			t.Errorf("%s: %v", what, err)
		}
		onlyIssued(t, s, dir, what)
		if err := set(c[1])(); err != nil {
			t.Fatal(err)
		}
	}
	// marked reported meanwhile, it may still leave
	n.Fresh = set("status = 'reported'")
	addIssue(t, s, n)
	onlyIssued(t, s, dir, "reported", "0.1")
}

// A withdrawn finding that the report lists must still be withdrawn, and as the
// same: no commit shows a change of that.
func TestIssueWithdrawnSame(t *testing.T) {
	s, dir, fd := ready(t)
	if err := s.Withdraw(eng, fd, WithdrawAs{Type: "out_of_scope"}, "not theirs", uAlice, nil); err != nil {
		t.Fatal(err)
	}
	ref, err := s.Finding(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	n := draftIssue("0.1", 0)
	n.Withdrawn = []FindingRef{ref}
	set := func(what string) func() error {
		return func() error {
			_, err := s.db.Exec("UPDATE finding_state SET "+what+" WHERE eng = ? AND fid = 'F-001'", eng)
			return err
		}
	}
	for what, c := range map[string][2]string{
		"restored":     {"status = 'draft'", "status = 'withdrawn'"},
		"another type": {"withdrawn_type = 'risk_accepted'", "withdrawn_type = 'out_of_scope'"},
		"another one":  {"withdrawn_dup = 'F-009'", "withdrawn_dup = ''"},
	} {
		n.Fresh = set(c[0])
		if _, err := s.AddIssue(t.Context(), n, uDora); !errors.Is(err, ErrIssueReport) {
			t.Errorf("%s: %v", what, err)
		}
		onlyIssued(t, s, dir, what)
		if err := set(c[1])(); err != nil {
			t.Fatal(err)
		}
	}
	// the report does not say why, so that may change
	n.Fresh = set("withdrawn_reason = 'another reason'")
	addIssue(t, s, n)
	onlyIssued(t, s, dir, "another reason", "0.1")
}

// The wait for the engagement's lock ends with the caller's context, and
// nothing is kept.
func TestAddIssueLockContext(t *testing.T) {
	s, dir, _ := ready(t)
	unlock := s.LockEngagement(eng)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := s.AddIssue(ctx, draftIssue("0.1", 0), uDora)
		done <- err
	}()
	untilWaiting(t, s, unlock, done)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the wait goes on without its caller")
	}
	unlock()
	onlyIssued(t, s, dir, "cancelled")
}

// Fresh has the last word, while nobody can write to the engagement.
func TestAddIssueFresh(t *testing.T) {
	s, dir, _ := ready(t)
	boom, asked := errors.New("the report changed"), false
	n := draftIssue("0.1", 0)
	n.Fresh = func() error {
		asked = true
		if st := s.LockStates(); len(st) != 1 || st[0].Eng != eng || st[0].Held == 0 {
			t.Errorf("the engagement's lock is not held: %+v", st)
		}
		return boom
	}
	if _, err := s.AddIssue(t.Context(), n, uDora); !errors.Is(err, boom) || !asked {
		t.Errorf("err %v, asked %v", err, asked)
	}
	onlyIssued(t, s, dir, "refused by Fresh")
	n.Fresh = func() error { return nil }
	addIssue(t, s, n)
	onlyIssued(t, s, dir, "in the end", "0.1")
}

func TestAddIssueFileFails(t *testing.T) {
	s, dir, _ := ready(t)
	// a file in the folder's place
	if err := errors.Join(os.MkdirAll(filepath.Join(dir, ".yars"), 0o700), os.WriteFile(filepath.Join(dir, ".yars", "issued"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddIssue(t.Context(), draftIssue("0.1", 0), uDora); err == nil || errors.Is(err, ErrInvalidValue) {
		t.Errorf("err %v", err)
	}
	if is, err := s.db.Issues(eng); err != nil || len(is) != 0 {
		t.Errorf("a row without its file: %+v %v", is, err)
	}
}

func TestAddIssueRowFails(t *testing.T) {
	s, dir, _ := ready(t)
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON report_issues BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddIssue(t.Context(), draftIssue("0.1", 0), uDora); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("err %v", err)
	}
	onlyIssued(t, s, dir, "the row failed")
}

// A path is made from plain names only, also from those the database gives
// back: it may have been restored from an uploaded backup.
func TestIssuePath(t *testing.T) {
	s, dir, _ := ready(t)
	for _, bad := range [][3]string{
		{eng, "../1.0", "a.pdf"}, {eng, "1.0/x", "a.pdf"}, {eng, "1", "a.pdf"}, {eng, "1.0\n", "a.pdf"}, {eng, "", "a.pdf"},
		{eng, "0.1", "a.sh"}, {eng, "0.1", "a"}, {eng, "0.1", "a.PDF"}, {eng, "0.1", "../a.pdf"}, {eng, "0.1", ""},
		{eng, "0.1", "a.DOCX"}, {eng, "0.1", "a.docm"}, {eng, "0.1", "a.docx.sh"}, {eng, "0.1", "../a.docx"},
		{"../x", "0.1", "a.pdf"}, {"", "0.1", "a.pdf"}, {".git", "0.1", "a.pdf"},
	} {
		n := draftIssue(bad[1], 0)
		n.Eng, n.Filename = bad[0], bad[2]
		if _, err := s.AddIssue(t.Context(), n, uDora); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, at := range [][2]string{{eng, "../1.0"}, {eng, "1"}, {"../x", "0.1"}} {
		if _, _, err := s.IssueFile(at[0], at[1]); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("read %q: %v", at, err)
		}
		if err := s.RemoveIssue(at[0], at[1], uDora); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("remove %q: %v", at, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, ".yars", "issued")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a folder was made: %v", err)
	}
	for name, want := range map[string]string{"a.pdf": ".yars/issued/acme/0.1.pdf", "a.docx": ".yars/issued/acme/0.1.docx"} {
		if got, err := issuedPath("acme", "0.1", name); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", name, got, err, want)
		}
	}
	// a row whose file name leads to another kind of file, or elsewhere
	addIssue(t, s, draftIssue("0.1", 0))
	for _, name := range []string{"x.sh", "../x.docx"} {
		if _, err := s.db.Exec("UPDATE report_issues SET filename = ?", name); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.IssueFile(eng, "0.1"); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("a row with the file name %s: %v", name, err)
		}
	}
}

// A Word version is kept, given out, checked and removed as a PDF is.
func TestAddIssueWord(t *testing.T) {
	s, dir, _ := ready(t)
	n := asWord(draftIssue("0.1", 0))
	r := addIssue(t, s, n)
	onlyIssued(t, s, dir, "issued", "0.1")
	p := issuedFile(dir, eng, "0.1.docx")
	if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, n.Data) {
		t.Errorf("the file %q %v", b, err)
	}
	if got, b, err := s.IssueFile(eng, "0.1"); err != nil || got != r || got.Filename != "acme-0.1-draft.docx" || !bytes.Equal(b, n.Data) {
		t.Errorf("read back %+v %q %v", got, b, err)
	}
	check := func(what string, want ...string) {
		t.Helper()
		if got, err := CheckIssued(dir, s.db); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q %v, want %q", what, got, err, want)
		}
	}
	check("as it was issued")
	if err := os.WriteFile(p, []byte("PK 0.9"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("one byte changed", "issued report "+eng+" 0.1: the file was changed")
	if _, _, err := s.IssueFile(eng, "0.1"); !errors.Is(err, ErrIssueChanged) {
		t.Errorf("one byte changed: %v", err)
	}
	// the next version may be of the other format
	addIssue(t, s, draftIssue("0.2", 1))
	onlyIssued(t, s, dir, "a PDF after it", "0.1", "0.2")
	for _, v := range []string{"0.2", "0.1"} {
		if err := s.RemoveIssue(eng, v, uDora); err != nil {
			t.Fatal(err)
		}
	}
	onlyIssued(t, s, dir, "removed")
}

// A stop between a file and its row leaves the file. The version that is then
// issued in the other format takes its place, once it has its row.
func TestAddIssueOtherFormatLeftover(t *testing.T) {
	s, dir, _ := ready(t)
	left := func(name string) {
		t.Helper()
		p := issuedFile(dir, eng, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte("left"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	left("0.1.pdf")
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON report_issues BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddIssue(t.Context(), asWord(draftIssue("0.1", 0)), uDora); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("err %v", err)
	}
	if files, err := os.ReadDir(issuedFile(dir, eng, "")); err != nil || len(files) != 1 || files[0].Name() != "0.1.pdf" {
		t.Errorf("the row failed: files %v %v", files, err)
	}
	if _, err := s.db.Exec("DROP TRIGGER boom"); err != nil {
		t.Fatal(err)
	}
	addIssue(t, s, asWord(draftIssue("0.1", 0)))
	onlyIssued(t, s, dir, "Word over a PDF", "0.1")
	left("0.2.docx")
	addIssue(t, s, draftIssue("0.2", 1))
	onlyIssued(t, s, dir, "a PDF over Word", "0.1", "0.2")

	// one that cannot be removed does not take the version back
	if err := os.MkdirAll(issuedFile(dir, eng, "0.3.docx/x"), 0o700); err != nil {
		t.Fatal(err)
	}
	addIssue(t, s, draftIssue("0.3", 2))
	if _, _, err := s.IssueFile(eng, "0.3"); err != nil {
		t.Errorf("beside a file that stays: %v", err)
	}
}

// What is handed out is what was issued, to the byte, or nothing.
func TestIssueFileChecksBytes(t *testing.T) {
	s, dir, _ := ready(t)
	addIssue(t, s, draftIssue("0.1", 0))
	if _, _, err := s.IssueFile(eng, "0.2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a version that was never issued: %v", err)
	}
	p := issuedFile(dir, eng, "0.1.pdf")
	for what, b := range map[string]string{"one byte changed": "%PDF-1.7 0.2", "cut off": "%PDF-1.7", "longer": "%PDF-1.7 0.1 "} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, data, err := s.IssueFile(eng, "0.1"); !errors.Is(err, ErrIssueChanged) || data != nil {
			t.Errorf("%s: %q %v", what, data, err)
		}
	}
	if err := os.WriteFile(p, []byte("%PDF-1.7 0.1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.IssueFile(eng, "0.1"); err != nil {
		t.Errorf("put right: %v", err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.IssueFile(eng, "0.1"); !errors.Is(err, ErrIssueChanged) {
		t.Errorf("no file: %v", err)
	}
	// a link is not followed, not even to the same bytes
	if err := errors.Join(os.WriteFile(filepath.Join(dir, "same.pdf"), []byte("%PDF-1.7 0.1"), 0o600), os.Symlink(filepath.Join(dir, "same.pdf"), p)); err != nil {
		t.Fatal(err)
	}
	if _, data, err := s.IssueFile(eng, "0.1"); !errors.Is(err, ErrIssueChanged) || data != nil {
		t.Errorf("a link: %q %v", data, err)
	}
}

// The versions of an engagement whose folder was deleted are as gone as it.
func TestIssueOfADeletedEngagement(t *testing.T) {
	s, dir, _ := ready(t)
	addIssue(t, s, draftIssue("0.1", 0))
	if err := os.RemoveAll(filepath.Join(dir, "engagements", eng)); err != nil {
		t.Fatal(err)
	}
	if _, data, err := s.IssueFile(eng, "0.1"); !errors.Is(err, ErrNotFound) || data != nil {
		t.Errorf("read: %q %v", data, err)
	}
	if err := s.RemoveIssue(eng, "0.1", uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed: %v", err)
	}
	onlyIssued(t, s, dir, "in the end", "0.1")
}

func TestRemoveIssue(t *testing.T) {
	s, dir, _ := ready(t)
	addIssue(t, s, draftIssue("0.1", 0))
	addIssue(t, s, draftIssue("0.2", 1))
	for _, u := range []struct {
		what string
		err  error
	}{{"a pentester", s.RemoveIssue(eng, "0.2", uAlice)}, {"a reviewer", s.RemoveIssue(eng, "0.2", uBob)}} {
		if !denied(u.err) || u.err.Error() != "only a director can remove an issued report" {
			t.Errorf("%s: %v", u.what, u.err)
		}
	}
	if err := s.RemoveIssue(eng, "0.1", uDora); !errors.Is(err, ErrIssueNotNewest) {
		t.Errorf("an older one: %v", err)
	}
	if err := s.RemoveIssue(eng, "0.3", uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("one that was never issued: %v", err)
	}
	onlyIssued(t, s, dir, "after the refusals", "0.1", "0.2")

	if err := s.RemoveIssue(eng, "0.2", uDora); err != nil {
		t.Fatal(err)
	}
	onlyIssued(t, s, dir, "removed", "0.1")
	l, err := s.db.AuditLog(1)
	if err != nil || len(l) != 1 || l[0].Action != "export.issue.remove" || l[0].Actor != "dora" || l[0].Target != eng || l[0].Detail != "0.2 draft" {
		t.Errorf("audit %+v %v", l, err)
	}
	addIssue(t, s, draftIssue("0.2", 1))

	// a version whose file is gone can still be taken back
	if err := os.Remove(issuedFile(dir, eng, "0.2.pdf")); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveIssue(eng, "0.2", uDora); err != nil {
		t.Errorf("without its file: %v", err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveIssue(eng, "0.1", uDora); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
	onlyIssued(t, s, dir, "archived", "0.1")
}

// A removal waits for an issue that is under way: the file it deletes is
// then never the one that issue just wrote.
func TestRemoveIssueWaits(t *testing.T) {
	s, dir, _ := ready(t)
	addIssue(t, s, draftIssue("0.1", 0))
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() { done <- s.RemoveIssue(eng, "0.1", uDora) }()
	untilWaiting(t, s, unlock, done)
	onlyIssued(t, s, dir, "while the lock is held", "0.1")
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	onlyIssued(t, s, dir, "in the end")
}

// The reports of a deleted engagement are another client's: a new one with
// its ID has none of them, whether it is a pentest or a retest.
func TestNewEngagementInheritsNoIssues(t *testing.T) {
	s, dir, fd := ready(t)
	addIssue(t, s, draftIssue("0.1", 0))
	for _, id := range []string{"beta", "rt", "gamma"} {
		p := issuedFile(dir, id, "1.0.pdf")
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte("%PDF-1.7 old"), 0o600)); err != nil {
			t.Fatal(err)
		}
		if err := s.db.TxFor(id, func(tx *db.Tx) error {
			_, err := tx.AddIssue(db.ReportIssue{Eng: id, Version: "1.0", Status: IssueFinal, TS: "2025-01-01T00:00:00Z", Filename: "old-1.0.pdf"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	noFolder := func(id string) {
		t.Helper()
		if _, err := os.Lstat(filepath.Join(dir, ".yars", "issued", id)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s has a folder: %v", id, err)
		}
	}
	noRows := func(id string) {
		t.Helper()
		if is, err := s.db.Issues(id); err != nil || len(is) != 0 {
			t.Errorf("%s has rows: %+v %v", id, is, err)
		}
	}
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "B"}, alice); err != nil {
		t.Fatal(err)
	}
	noRows("beta")
	noFolder("beta")
	// a retest that is refused leaves the rows, so their files too
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd}, "", uDora); err == nil {
		t.Fatal("a draft was retested")
	}
	if is, _ := s.db.Issues("rt"); len(is) != 1 {
		t.Errorf("a refused retest dropped the rows: %+v", is)
	}
	if _, err := os.Stat(issuedFile(dir, "rt", "1.0.pdf")); err != nil {
		t.Errorf("a refused retest dropped the file: %v", err)
	}
	retestFirst(t, s, "rt", eng)
	noRows("rt")
	noFolder("rt")
	if err := New(s.repo, s.Config(), nil).CreateEngagement(Engagement{ID: "gamma", Name: "C"}, alice); err != nil {
		t.Fatal(err)
	}
	noFolder("gamma")
	onlyIssued(t, s, dir, "the other engagement", "0.1")
}
