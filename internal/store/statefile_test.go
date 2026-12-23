package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// stateText is the engagement's state file; made twice, it is the same.
func stateText(t *testing.T, s *Store, engID string) string {
	t.Helper()
	b, err := s.StateFile(engID)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := s.StateFile(engID); err != nil || !bytes.Equal(again, b) {
		t.Fatalf("made twice: %v\n%s\n%s", err, b, again)
	}
	return string(b)
}

// readState is the engagement's state file as a YAML reader has it.
func readState(t *testing.T, s *Store, engID string) map[string]any {
	t.Helper()
	text := stateText(t, s, engID)
	var out map[string]any
	if err := yaml.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return out
}

// stateEntries are the findings of the engagement's state file.
func stateEntries(t *testing.T, s *Store, engID string, n int) []map[string]any {
	t.Helper()
	list, _ := readState(t, s, engID)["findings"].([]any)
	if len(list) != n {
		t.Fatalf("%d findings, want %d: %v", len(list), n, list)
	}
	var out []map[string]any
	for _, e := range list {
		out = append(out, e.(map[string]any))
	}
	return out
}

// wantEntry compares one finding of the file whole: a key too many is as
// wrong as one that is missing.
func wantEntry(t *testing.T, got, want map[string]any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}

// pushText changes the finding's text in its repository as a push does: no
// approval moves with it.
func pushText(t *testing.T, s *Store, fd string) {
	t.Helper()
	dir := s.Repo().Dir
	p := filepath.Join(dir, "engagements", eng, "findings", fd, "finding.md")
	if err := os.WriteFile(p, append(rawFile(t, dir, fd), "\nPushed.\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Join(dir, "engagements", eng), "commit", "-qam", "F-001: pushed")
}

// rowTime sets the time of a finding's chat rows of one event.
func rowTime(t *testing.T, s *Store, engID, fid string, act workflow.Action, ts string) {
	t.Helper()
	res, err := s.db.Exec("UPDATE chat SET ts = ? WHERE eng = ? AND fid = ? AND event = ?", ts, engID, fid, string(act))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("%s: %d rows of %s", fid, n, act)
	}
}

func dismissRow(t *testing.T, s *Store, x db.Dismissal) {
	t.Helper()
	if err := s.db.TxFor(x.Eng, func(tx *db.Tx) error { return tx.Dismiss(x) }); err != nil {
		t.Fatal(err)
	}
}

// One finding in each status, the first a retest copy: the file has who and
// when for each, and nothing else.
func TestStateFile(t *testing.T) {
	const rt = "acme-retest"
	s, fd := completed(t)
	if err := s.CreateRetest(Engagement{ID: rt, Name: "ACME retest"}, eng, []string{fd}, "", uDora); err != nil {
		t.Fatal(err)
	}
	do := func(dir string, act workflow.Action, reason string, u config.User) {
		t.Helper()
		if err := s.Transition(rt, dir, act, reason, u); err != nil {
			t.Fatal(err)
		}
	}
	add := func(title string) string {
		t.Helper()
		f, err := s.CreateFinding(rt, title, alice)
		if err != nil {
			t.Fatal(err)
		}
		return f.Dir
	}
	if err := s.SetRetestResult(rt, fd, "fixed", uDora); err != nil {
		t.Fatal(err)
	}
	approve(t, s, rt, fd)
	do(fd, workflow.Report, "", uDora)
	// the row's time is written in UTC and to the second
	rowTime(t, s, rt, "F-001", workflow.Approve, "2026-12-11T11:30:00.5+02:00")

	add("XSS")
	dismissRow(t, s, db.Dismissal{Eng: rt, Fid: "F-002", Rule: "no-passive-voice", QuoteHash: "q1", Level: "warning", By: "bob", At: "2026-12-10T16:20:00Z", Reason: "a quote"})
	dismissRow(t, s, db.Dismissal{Eng: rt, Fid: "F-002", Rule: "ip", QuoteHash: "q2", Level: "error", By: "carol", At: "2026-12-10T17:00:00Z", Reason: "a test net"})

	half := add("CSRF")
	if err := s.SetReviewers(rt, half, []string{"bob", "carol"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSeverity(rt, half, "low", "", alice); err != nil {
		t.Fatal(err)
	}
	do(half, workflow.Submit, "", uAlice)
	do(half, workflow.Clear, "", uBob)

	approve(t, s, rt, add("Open redirect"))
	rowTime(t, s, rt, "F-004", workflow.Approve, "2026-12-11T10:00:00Z")

	if err := s.Withdraw(rt, add("Clickjacking"), WithdrawAs{Type: "other"}, "out of scope", uAlice, nil); err != nil {
		t.Fatal(err)
	}
	rowTime(t, s, rt, "F-005", workflow.Withdraw, "2026-12-12T08:15:00Z")

	want := map[string]any{
		"engagement": rt,
		"workflow":   "standard",
		"findings": []any{
			map[string]any{"id": "F-001", "title": "SQL injection", "status": "reported", "author": "alice",
				"signed_off": []any{"bob"},
				"approved":   map[string]any{"by": "dora", "at": "2026-12-11T09:30:00Z"},
				"retest":     map[string]any{"of": eng + "/" + fd, "result": "fixed"}},
			map[string]any{"id": "F-002", "title": "XSS", "status": "draft", "author": "alice",
				"dismissed": []any{
					map[string]any{"rule": "ip", "level": "error", "by": "carol", "at": "2026-12-10T17:00:00Z"},
					map[string]any{"rule": "no-passive-voice", "level": "warning", "by": "bob", "at": "2026-12-10T16:20:00Z"}}},
			map[string]any{"id": "F-003", "title": "CSRF", "status": "verification", "author": "alice",
				"signed_off": []any{"bob"}},
			map[string]any{"id": "F-004", "title": "Open redirect", "status": "complete", "author": "alice",
				"signed_off": []any{"bob"},
				"approved":   map[string]any{"by": "dora", "at": "2026-12-11T10:00:00Z"}},
			map[string]any{"id": "F-005", "title": "Clickjacking", "status": "withdrawn", "author": "alice",
				"withdrawn": map[string]any{"by": "alice", "at": "2026-12-12T08:15:00Z", "type": "other"}},
		},
	}
	wantEntry(t, readState(t, s, rt), want)

	// archived: the row's own name and time
	if err := s.db.Archive(rt, "dora"); err != nil {
		t.Fatal(err)
	}
	m, err := s.db.EngMeta(rt)
	if err != nil || m.ArchivedAt == "" {
		t.Fatalf("archived %+v %v", m, err)
	}
	want["archived"] = map[string]any{"by": "dora", "at": m.ArchivedAt}
	wantEntry(t, readState(t, s, rt), want)
}

// A copy's result is in the file too when only the database has it.
func TestStateFileStoredResult(t *testing.T) {
	s, _, fd := newFinding(t)
	putState(t, s, fd, db.State{Status: "draft", RetestSource: "old/F-001-x", RetestResult: "not_fixed"})
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "draft", "author": "alice",
		"retest": map[string]any{"of": "old/F-001-x", "result": "not_fixed"}})
}

// The file has the status the pages show: an approved finding changed by a
// push waits for its review again, and its approval is for another text.
func TestStateFileDrifted(t *testing.T) {
	s, fd := completed(t)
	pushText(t, s, fd)
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "verification", "author": "alice"})
}

// A director's edit of a complete finding keeps the approval, and no
// sign-off: nobody signed this text off.
func TestStateFileDirectorEdit(t *testing.T) {
	s, fd := completed(t)
	rowTime(t, s, eng, "F-001", workflow.Approve, "2026-12-11T09:30:00Z")
	if err := s.UpdateSection(eng, fd, "Impact", "Edited by a director.", "", uDora); err != nil {
		t.Fatal(err)
	}
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "complete", "author": "alice",
		"approved": map[string]any{"by": "dora", "at": "2026-12-11T09:30:00Z"}})
}

// A finding approved, reverted and approved again has the second approval.
func TestStateFileSecondApproval(t *testing.T) {
	s, fd := completed(t)
	dan := config.User{Username: "dan", Role: "director"}
	for _, step := range []struct {
		a      workflow.Action
		reason string
		u      config.User
	}{{workflow.Reopen, "wrong host", uDora}, {workflow.Clear, "", uBob}, {workflow.Approve, "", dan}} {
		if err := s.Transition(eng, fd, step.a, step.reason, step.u); err != nil {
			t.Fatal(err)
		}
	}
	if a, _ := stateEntries(t, s, eng, 1)[0]["approved"].(map[string]any); a["by"] != "dan" {
		t.Fatalf("approved %v", a)
	}
}

// A finding from before the database has no chat row of its approval or its
// withdrawal: what is not known is left out.
func TestStateFileWithoutRows(t *testing.T) {
	s, _, fd := newFinding(t)
	putState(t, s, fd, db.State{Status: "complete"})
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "complete", "author": "alice"})
	putState(t, s, fd, db.State{Status: workflow.Withdrawn, WithdrawnBy: "dora"})
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "withdrawn", "author": "alice",
		"withdrawn": map[string]any{"by": "dora"}})
	putState(t, s, fd, db.State{Status: workflow.Withdrawn})
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "withdrawn", "author": "alice"})
}

// A withdrawal has its type and, for a duplicate, the other finding.
func TestStateFileWithdrawType(t *testing.T) {
	s, _, fd := newFinding(t)
	for _, c := range []struct {
		title string
		as    WithdrawAs
	}{{"XSS", WithdrawAs{Type: workflow.Duplicate, DuplicateOf: fd}}, {"CSRF", WithdrawAs{Type: "out_of_scope"}}} {
		if err := s.Withdraw(eng, second(t, s, c.title), c.as, "private", uAlice, nil); err != nil {
			t.Fatal(err)
		}
	}
	const at = "2026-12-12T08:15:00Z"
	rowTime(t, s, eng, "F-002", workflow.Withdraw, at)
	rowTime(t, s, eng, "F-003", workflow.Withdraw, at)
	e := stateEntries(t, s, eng, 3)
	wantEntry(t, e[1], map[string]any{"id": "F-002", "title": "XSS", "status": "withdrawn", "author": "alice",
		"withdrawn": map[string]any{"by": "alice", "at": at, "type": "duplicate", "duplicate_of": "F-001"}})
	wantEntry(t, e[2], map[string]any{"id": "F-003", "title": "CSRF", "status": "withdrawn", "author": "alice",
		"withdrawn": map[string]any{"by": "alice", "at": at, "type": "out_of_scope"}})
}

// A title that means something to YAML is read back as the text it is.
func TestStateFileText(t *testing.T) {
	s, _ := withEngagement(t)
	titles := []string{"a: b # c", `The "admin" user's page`, "- starts with a dash", "yes", "true", "2026-12-13"}
	for _, title := range titles {
		if _, err := s.CreateFinding(eng, title, alice); err != nil {
			t.Fatalf("%q: %v", title, err)
		}
	}
	for i, e := range stateEntries(t, s, eng, len(titles)) {
		if e["title"] != titles[i] {
			t.Errorf("title %v (%T), want %q", e["title"], e["title"], titles[i])
		}
	}
	// a reader of YAML 1.1 takes a bare yes for true
	if text := stateText(t, s, eng); !strings.Contains(text, `title: "yes"`) {
		t.Errorf("a bare yes:\n%s", text)
	}
}

// What people wrote to each other stays out: the chat and the reasons.
func TestStateFileLeavesOut(t *testing.T) {
	s, _, fd := ready(t)
	do := func(dir string, act workflow.Action, reason string, u config.User) {
		t.Helper()
		if err := s.Transition(eng, dir, act, reason, u); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.PostChat(eng, fd, chatMsg("private: a message"), uBob); err != nil {
		t.Fatal(err)
	}
	do(fd, workflow.Submit, "", uAlice)
	do(fd, workflow.Return, "private: a return", uBob)
	dismissRow(t, s, db.Dismissal{Eng: eng, Fid: "F-001", Rule: "ip", QuoteHash: "q1", Level: "error", By: "bob", Reason: "private: a dismissal"})
	gone, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Withdraw(eng, gone.Dir, WithdrawAs{Type: "other"}, "private: a withdrawal", uAlice, nil); err != nil {
		t.Fatal(err)
	}

	e := stateEntries(t, s, eng, 2)
	if e[0]["status"] != "draft" || e[0]["dismissed"] == nil || e[1]["withdrawn"] == nil {
		t.Fatalf("entries %v", e)
	}
	if text := stateText(t, s, eng); strings.Contains(text, "private") {
		t.Fatalf("a reason or a message is in the file:\n%s", text)
	}
}

// A finding that does not read is named by its folder, in its place; two
// folders with one ID are two entries.
func TestStateFileUnreadable(t *testing.T) {
	s, dir, fd := newFinding(t)
	findings := filepath.Join(dir, "engagements", eng, "findings")
	for name, raw := range map[string][]byte{"F-001-twin": rawFile(t, dir, fd), "F-009-x": []byte("no front matter\n"), "F-010-y": rawFile(t, dir, fd)} {
		if err := os.Mkdir(filepath.Join(findings, name), 0o755); err != nil {
			t.Fatal(err)
		}
		raw = bytes.Replace(raw, []byte("title: SQL injection"), []byte("title: "+name), 1)
		if err := os.WriteFile(filepath.Join(findings, name, "finding.md"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	e := stateEntries(t, s, eng, 4)
	draft := func(title string) map[string]any {
		return map[string]any{"id": "F-001", "title": title, "status": "draft", "author": "alice"}
	}
	wantEntry(t, e[0], draft("SQL injection"))
	wantEntry(t, e[1], draft("F-001-twin"))
	wantEntry(t, e[2], map[string]any{"folder": "F-009-x", "unreadable": true})
	wantEntry(t, e[3], draft("F-010-y"))
}

// In the simple workflow Complete is the approval, and nobody signs off.
func TestStateFileSimple(t *testing.T) {
	s, _, fd := simpleDraft(t)
	if err := s.Transition(eng, fd, workflow.Complete, "", sBen); err != nil {
		t.Fatal(err)
	}
	rowTime(t, s, eng, "F-001", workflow.Complete, "2026-12-11T09:30:00Z")
	if w := readState(t, s, eng)["workflow"]; w != "simple" {
		t.Fatalf("workflow %v", w)
	}
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "complete", "author": "anna",
		"approved": map[string]any{"by": "ben", "at": "2026-12-11T09:30:00Z"}})
	pushText(t, s, fd)
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "draft", "author": "anna"})
}

func TestStateFileWithoutDatabase(t *testing.T) {
	s, _ := completed(t)
	if b, err := New(s.repo, s.Config(), nil).StateFile(eng); !errors.Is(err, ErrNoDB) || b != nil {
		t.Fatalf("%q %v", b, err)
	}
}

// What cannot be read fails the file: one with a hole is worse than none.
func TestStateFileReadFails(t *testing.T) {
	s, _ := completed(t)
	for _, table := range []string{"engagement_meta", "finding_state", "chat", "dismissals"} {
		if _, err := s.db.Exec("ALTER TABLE " + table + " RENAME TO away"); err != nil {
			t.Fatal(err)
		}
		if b, err := s.StateFile(eng); err == nil || b != nil {
			t.Errorf("without %s: %v\n%s", table, err, b)
		}
		if _, err := s.db.Exec("ALTER TABLE away RENAME TO " + table); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.StateFile("none"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such engagement: %v", err)
	}
	stateEntries(t, s, eng, 1)
}

// A Full ZIP gets the state as it is now. Only an archived engagement that has
// the file keeps its own: nothing can have changed since.
func TestZipState(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	now := func(when string, archived bool) {
		t.Helper()
		if b, err := s.ZipState(eng); err != nil || string(b) != stateText(t, s, eng) {
			t.Fatalf("%s: %v\n%s", when, err, b)
		}
		if _, ok := readState(t, s, eng)["archived"]; ok != archived {
			t.Fatalf("%s: archived %v", when, ok)
		}
	}
	now("open", false)

	// archived before there was such a file: it is in the ZIP alone
	head := git(t, ed, "rev-parse", "HEAD")
	if err := s.db.Archive(eng, "dora"); err != nil {
		t.Fatal(err)
	}
	now("archived without the file", true)
	if at := git(t, ed, "rev-parse", "HEAD"); at != head {
		t.Fatalf("committed: %s", logOf(t, ed, "%an|%s"))
	}
	wantClean(t, ed)
	if err := s.Unarchive(eng, uDora); err != nil {
		t.Fatal(err)
	}

	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if b, err := s.ZipState(eng); err != nil || b != nil {
		t.Fatalf("archived: %v\n%s", err, b)
	}

	// a reopening that could not take the file away: it says archived still
	undo := lockIndex(t, ed)
	err := s.Unarchive(eng, uDora)
	undo()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(ed, StateFileName)); err != nil {
		t.Fatal(err)
	}
	now("open with the file left over", false)
}

// The whole text, of an engagement with no findings.
func TestStateFileEmpty(t *testing.T) {
	s, _ := withEngagement(t)
	want := "# Written by YARS. YARS does not read it.\nengagement: " + eng + "\nworkflow: standard\nfindings: []\n"
	if got := stateText(t, s, eng); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
