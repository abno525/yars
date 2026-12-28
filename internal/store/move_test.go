package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"image/color"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/workflow"
)

// repoOf is engagement e's repository.
func repoOf(dir, e string) string { return filepath.Join(dir, "engagements", e) }

// folderIn is the folder of finding fd in engagement e.
func folderIn(dir, e, fd string) string { return filepath.Join(repoOf(dir, e), "findings", fd) }

// commitIn commits what a hand changed in engagement e.
func commitIn(t *testing.T, s *Store, dir, e, msg string) {
	t.Helper()
	git(t, repoOf(dir, e), "add", "-A")
	git(t, repoOf(dir, e), "commit", "-qm", msg)
	s.Invalidate(e)
}

// hookIn puts a git hook in engagement e and returns what removes it.
func hookIn(t *testing.T, dir, e, name, script string) (remove func()) {
	t.Helper()
	p := filepath.Join(repoOf(dir, e), ".git", "hooks", name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755)); err != nil {
		t.Fatal(err)
	}
	return func() { os.Remove(p) }
}

// moveTo moves finding fd from one engagement to another as dora.
func moveTo(t *testing.T, s *Store, from, fd, to string) FindingRef {
	t.Helper()
	ref, err := s.MoveFinding(from, fd, to, false, uDora)
	if err != nil {
		t.Fatalf("%s/%s to %s: %v", from, fd, to, err)
	}
	return ref
}

// leftNothing checks that engagement e has no finding fd, on disk and in git.
func leftNothing(t *testing.T, dir, e, fd string) {
	t.Helper()
	if _, err := os.Lstat(folderIn(dir, e, fd)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s has the folder %s (%v)", e, fd, err)
	}
	if out := git(t, repoOf(dir, e), "ls-tree", "-r", "--name-only", "HEAD", "findings/"+fd+"/"); out != "" {
		t.Errorf("%s has in git:\n%s", e, out)
	}
	if out := git(t, repoOf(dir, e), "status", "--porcelain"); out != "" {
		t.Errorf("the work tree of %s is not clean:\n%s", e, out)
	}
}

func openMoves(t *testing.T, s *Store) []db.Move {
	t.Helper()
	l, err := s.db.OpenMoves()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// texts are the messages people wrote about a finding, in order.
func texts(t *testing.T, s *Store, e, fd string) (out []string) {
	t.Helper()
	msgs, err := s.Chat(e, fd)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if m.Event == "" {
			out = append(out, m.Text)
		}
	}
	return out
}

const movedText = `---
# a comment of the team
id: F-001
title: SQL injection
status: draft
severity: high
severity_reason: 'as agreed'   # two   spaces
author: alice
co_authors: [carol]
template: sqli
template_commit: 0123456789abcdef0123456789abcdef01234567
house_key: {a: 1}
---

## Recommendation

Bind.

## Impact

![shot](attachments/shot.png) and [the log](attachments/req.txt)


## Description

First.
`

// Everything of a finding goes along to the byte, but its number: the text in
// its own layout, the files, the evidence, a purged one as purged, and the
// threads. It is a draft there. Here nothing is left.
func TestMoveFinding(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	held, lost := fileOf(pcapHead, 5000), fileOf(pcapHead, 6000)
	files := map[string][]byte{"finding.md": []byte(movedText), "attachments/shot.png": pngBytes(t, color.White), "attachments/req.txt": []byte("GET / HTTP/1.1\r\n\r\n"),
		"attachments/a.pcap": pointerTo(held).Bytes(), "attachments/b.pcap": pointerTo(lost).Bytes()}
	for name, b := range files {
		p := filepath.Join(folderIn(dir, eng, fd), filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, b, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	holdBytes(t, dir, eng, pointerTo(held), held)
	commitIn(t, s, dir, eng, "by hand")
	putState(t, s, fd, db.State{Status: "verification", Reviewers: []db.Reviewer{{Name: "bob"}}})
	root, err := s.PostChat(eng, fd, chat.Message{Text: "is this so?", Section: "Impact"}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PostChat(eng, fd, chat.Message{Text: "it is", Reply: root.ID}, uAlice); err != nil {
		t.Fatal(err)
	}
	// six findings were there once: their numbers are not given again
	for n := range 6 {
		if err := s.db.TxFor("beta", func(tx *db.Tx) error { return tx.PutState("beta", numberID(n+1), db.State{Status: "complete"}) }); err != nil {
			t.Fatal(err)
		}
	}
	before := map[string]string{eng: git(t, repoOf(dir, eng), "rev-parse", "HEAD"), "beta": git(t, repoOf(dir, "beta"), "rev-parse", "HEAD")}
	rec := &recorder{}
	s.OnEvent(rec.add)
	told := map[string]string{}
	s.OnChange(func(c Change) { told[c.Eng+"/"+c.Fid] = c.Kind })

	if _, err := s.MoveFinding(eng, fd, "beta", false, uAlice); !denied(err) {
		t.Fatalf("a pentester: %v", err)
	}
	ref, err := s.MoveFinding(eng, "1", "beta", false, uDora)
	if err != nil {
		t.Fatal(err)
	}
	if ref.EngID != "beta" || ref.Dir != "F-007-sql-injection" || ref.F.Meta.ID != "F-007" || ref.F.Meta.Status != "draft" || len(ref.F.Meta.Reviewers) != 0 {
		t.Fatalf("%s/%s %+v", ref.EngID, ref.Dir, ref.F.Meta)
	}
	files["finding.md"] = []byte(strings.Replace(movedText, "id: F-001", "id: F-007", 1))
	for name, want := range files {
		if got, err := os.ReadFile(filepath.Join(folderIn(dir, "beta", ref.Dir), filepath.FromSlash(name))); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %v\n%s\nwant\n%s", name, err, got, want)
		}
	}
	if a := attachmentIn(t, s, "beta", ref.Dir, "a.pcap"); !a.Evidence || a.Purged {
		t.Errorf("the evidence %+v", a)
	}
	if a := attachmentIn(t, s, "beta", ref.Dir, "b.pcap"); !a.Evidence || !a.Purged {
		t.Errorf("the purged evidence %+v", a)
	}
	if got := texts(t, s, "beta", ref.Dir); !slices.Equal(got, []string{"is this so?", "it is"}) {
		t.Errorf("the threads %q", got)
	}
	msgs, err := s.Chat("beta", ref.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(msgs, func(m chat.Message) bool { return m.ID == root.ID }); i < 0 || msgs[i].Section != "Impact" {
		t.Errorf("the thread's section: %+v", msgs)
	}
	if m := lastEvent(t, s, "beta", ref.Dir, EventMove); m.User != "dora" || m.Text != "" {
		t.Errorf("the move's event %+v", m)
	}

	leftNothing(t, dir, eng, fd)
	for e, want := range map[string]string{eng: "F-001: moved to another engagement", "beta": "F-007: moved here"} {
		if got := git(t, repoOf(dir, e), "log", "--format=%an|%s", before[e]+"..HEAD"); got != "dora|"+want {
			t.Errorf("the commits of %s: %q", e, got)
		}
	}
	if m, ok, err := s.db.MoveFrom(eng, "F-001"); err != nil || !ok || !m.Done || m.ToEng != "beta" || m.ToFid != "F-007" || m.ToDir != ref.Dir || m.By != "dora" {
		t.Errorf("the row %+v %v %v", m, ok, err)
	}
	if got := auditOf(t, s, "finding.move"); len(got) != 1 || got[0].Actor != "dora" || got[0].Target != eng+"/F-001" || got[0].Detail != "beta/F-007" {
		t.Errorf("the audit log %+v", got)
	}
	if got := rec.kinds(); !slices.Equal(got, []string{EventMoved, EventDeleted}) {
		t.Errorf("the events %v", got)
	}
	if e := rec.last(EventMoved); e.Eng != "beta" || e.Fid != "F-007" || e.Dir != ref.Dir || e.Title != "SQL injection" || e.Actor != "dora" || e.Author != "alice" {
		t.Errorf("%+v", e)
	}
	if e := rec.last(EventDeleted); e.Eng != eng || e.Fid != "F-001" || e.Dir != fd || e.Title != "SQL injection" || e.Actor != "dora" {
		t.Errorf("%+v", e)
	}
	if told[eng+"/F-001"] != ChangeContent || told["beta/F-007"] != ChangeContent {
		t.Errorf("told %v", told)
	}
	// the number is not given again here either
	if next, err := s.CreateFinding(eng, "XSS", alice); err != nil || next.F.Meta.ID != "F-002" {
		t.Errorf("the next finding %+v %v", next.F.Meta, err)
	}
	if _, err := s.MoveFinding(eng, fd, "beta", false, uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("once more: %v", err)
	}
}

// A file pushed with other line endings, or a byte order mark, keeps them.
func TestRenumbered(t *testing.T) {
	crlf := strings.ReplaceAll(movedText, "\n", "\r\n")
	for name, c := range map[string]string{"unix": movedText, "windows": crlf, "a byte order mark": "\ufeff" + movedText, "no body": "---\nid: F-001\ntitle: X\n---\n",
		"the number in the text": strings.Replace(movedText, "First.", "id: F-001", 1)} {
		got, err := renumbered([]byte(c), "F-007", nil, Engagement{Name: "Beta"})
		if want := strings.Replace(c, "id: F-001", "id: F-007", 1); err != nil || string(got) != want {
			t.Errorf("%s: %v\n%q\nwant\n%q", name, err, got, want)
		}
	}
	// the names among the template's values are those of the new engagement
	const fields = "template_fields:\n    host: api\n    client: ACME\n    engagement: ACME web\n"
	filled := strings.Replace(movedText, "house_key", fields+"house_key", 1)
	want := strings.NewReplacer("id: F-001", "id: F-007", "    client: ACME\n", "", "engagement: ACME web", "engagement: Beta").Replace(filled)
	for name, c := range map[string][2]string{"unix": {filled, want}, "windows": {strings.ReplaceAll(filled, "\n", "\r\n"), strings.ReplaceAll(want, "\n", "\r\n")}} {
		if got, err := renumbered([]byte(c[0]), "F-007", nil, Engagement{Name: "Beta"}); err != nil || string(got) != c[1] {
			t.Errorf("filled, %s: %v\n%q\nwant\n%q", name, err, got, c[1])
		}
	}
	// a text of the team's under the key stays, also when the template asks
	odd := strings.Replace(movedText, "house_key", "template_fields: ours\nhouse_key", 1)
	if got, err := renumbered([]byte(odd), "F-007", []string{"client"}, Engagement{Name: "Beta", Client: "B"}); err != nil || string(got) != strings.Replace(odd, "id: F-001", "id: F-007", 1) {
		t.Errorf("no list of values: %v\n%q", err, got)
	}
	mixed := strings.Replace(crlf, "title: SQL injection\r\n", "title: SQL injection\n", 1)
	got, err := renumbered([]byte(mixed), "F-007", nil, Engagement{})
	if err != nil || !bytes.Contains(got, []byte("id: F-007")) || !bytes.Contains(got, []byte("house_key")) {
		t.Errorf("both kinds: %v\n%q", err, got)
	}
	if _, err := renumbered([]byte("no front matter"), "F-007", nil, Engagement{}); err == nil {
		t.Error("a file that does not read was changed")
	}
}

// Not everybody who sees one engagement may know of the other: neither names it.
func TestMoveNamesNoOther(t *testing.T) {
	s, dir := newStore(t)
	const from, to = "zqacme", "zqbeta"
	for _, id := range []string{from, to} {
		if err := s.CreateEngagement(Engagement{ID: id, Name: "Web"}, alice); err != nil {
			t.Fatal(err)
		}
	}
	f, err := s.CreateFinding(from, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.AddMembers(from, "bob"); err != nil {
		t.Fatal(err)
	}
	m, err := s.PostChat(from, f.Dir, chatMsgText("@alice look"), uBob)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.AddUser(uDora); err != nil {
		t.Fatal(err)
	}
	for _, thread := range []string{m.ID, ""} {
		if _, err := s.db.AddNotification(db.Notification{User: "dora", Event: "mentioned", Eng: from, Dir: f.Dir, Fid: "F-001", Title: "SQL injection", Actor: "bob", Thread: thread}); err != nil {
			t.Fatal(err)
		}
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	ref := moveTo(t, s, from, f.Dir, to)

	said := map[string]string{from: "", to: ""}
	for e := range said {
		said[e] += git(t, repoOf(dir, e), "log", "-p", "--format=fuller")
	}
	msgs, err := s.Chat(to, ref.Dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(msgs)
	said[to] += string(b)
	for _, e := range rec.evs {
		b, _ := json.Marshal(e)
		said[e.Eng] += string(b)
	}
	notes, err := s.db.Notifications("dora", 10)
	if err != nil || len(notes) != 2 {
		t.Fatalf("%+v %v", notes, err)
	}
	for _, n := range notes {
		if want := map[bool]string{true: to, false: from}[n.Thread != ""]; n.Eng != want {
			t.Errorf("the notice %+v is in %s", n, n.Eng)
		}
		said[n.Eng] += fmt.Sprintf("%+v", n)
	}
	for e, other := range map[string]string{from: to, to: from} {
		if len(said[e]) < 100 || strings.Contains(said[e], other) {
			t.Errorf("%s says:\n%s", e, said[e])
		}
	}
}

// The finding takes its evidence along: the old engagement keeps no copy of it.
// Moved back, it has it again.
func TestMoveTakesEvidence(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	ref := moveTo(t, s, eng, fd, "beta")
	if l := evidenceFiles(t, dir, eng); len(l) != 0 || !EvidenceHeld(dir, "beta", p) {
		t.Errorf("left behind %v, held there %v", l, EvidenceHeld(dir, "beta", p))
	}
	ref = moveTo(t, s, "beta", ref.Dir, eng)
	if l := evidenceFiles(t, dir, "beta"); len(l) != 0 || attachment(t, s, ref.Dir, "cap.pcap").Purged {
		t.Errorf("after the way back: left behind %v, purged %v", l, attachment(t, s, ref.Dir, "cap.pcap").Purged)
	}
}

// While the move waits for its end the old copy of the finding has its evidence.
// Bytes that the new engagement lost meanwhile are not removed from the old one:
// they are the last ones.
func TestMoveKeepsTheLastEvidence(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	remove := waiting(t, s, dir, fd, false)
	if attachment(t, s, fd, "cap.pcap").Purged {
		t.Error("the old copy has no evidence before the move has ended")
	}
	if err := os.Remove(filepath.Join(dir, ".yars", "evidence", "beta", p.SHA256)); err != nil {
		t.Fatal(err)
	}
	remove()
	moveTo(t, s, eng, fd, "beta")
	if !EvidenceHeld(dir, eng, p) {
		t.Error("the last bytes are gone")
	}
}

// A pointer of another finding that cannot be read may be to the same bytes: they
// stay in the old engagement, and the log says so without the file's name. The
// finding's own pointer that cannot be read stops the move before it begins.
func TestMoveEvidencePointerUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	s, dir, fd := newFinding(t)
	beside(t, s)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	other, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	addFile(t, s, other.Dir, "zqname7f3kq.pcap", data, uAlice)
	shut := func(fd, name string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(filepath.Join(folderIn(dir, eng, fd), "attachments", name), mode); err != nil {
			t.Fatal(err)
		}
	}

	shut(fd, "cap.pcap", 0)
	if _, err := s.MoveFinding(eng, fd, "beta", false, uDora); err == nil {
		t.Error("it moves without its evidence")
	}
	shut(fd, "cap.pcap", 0o600)
	if !EvidenceHeld(dir, eng, p) || EvidenceHeld(dir, "beta", p) || len(openMoves(t, s)) != 0 {
		t.Errorf("after the refusal: held here %v, there %v, rows %+v", EvidenceHeld(dir, eng, p), EvidenceHeld(dir, "beta", p), openMoves(t, s))
	}

	lg, out := logs.NewRecorder()
	s.Logger = lg
	shut(other.Dir, "zqname7f3kq.pcap", 0)
	moveTo(t, s, eng, fd, "beta")
	shut(other.Dir, "zqname7f3kq.pcap", 0o600)
	if attachment(t, s, other.Dir, "zqname7f3kq.pcap").Purged {
		t.Error("the other finding lost its evidence")
	}
	if n := len(out.With("move: the evidence of a moved finding is left in its old engagement")); n != 1 || strings.Contains(out.Text(), "zqname7f3kq") || strings.Contains(out.Text(), p.SHA256) {
		t.Errorf("log:\n%s", out.Text())
	}
}

// A finding that a hand gave another number in the new engagement, while the move
// waited for its end, has its evidence there all the same: the old engagement
// keeps none, which a purge would not find.
func TestMoveEvidenceRenumberedThere(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	remove := waiting(t, s, dir, fd, false)
	const now = "F-009-sql-injection"
	git(t, repoOf(dir, "beta"), "mv", "findings/"+fd, "findings/"+now)
	file := filepath.Join(folderIn(dir, "beta", now), "finding.md")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, bytes.Replace(raw, []byte("id: F-001"), []byte("id: F-009"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	commitIn(t, s, dir, "beta", "renumber")
	remove()
	if _, err := s.MoveFinding(eng, fd, "beta", false, uDora); !denied(err) || len(openMoves(t, s)) != 0 {
		t.Fatalf("%v, rows %+v", err, openMoves(t, s))
	}
	if l := evidenceFiles(t, dir, eng); len(l) != 0 || !EvidenceHeld(dir, "beta", p) {
		t.Errorf("left behind %v, held there %v", l, EvidenceHeld(dir, "beta", p))
	}
}

// Evidence that the system does not remove from the old engagement does not stop
// the move. The log says so, without the file's name and hash, and a purge
// reaches it.
func TestMoveEvidenceNotRemoved(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	data, p := withEvidence(t, s, fd, "zqname7f3kq.pcap")
	old := filepath.Join(dir, ".yars", "evidence", eng, p.SHA256)
	s.moveStep = func(step string) {
		if step == "source" { // a folder in the bytes' place stands for what the system does not remove
			if err := errors.Join(os.Remove(old), os.MkdirAll(filepath.Join(old, "x"), 0o700)); err != nil {
				t.Error(err)
			}
		}
	}
	lg, out := logs.NewRecorder()
	s.Logger = lg
	ref := moveTo(t, s, eng, fd, "beta")
	if recs := out.With("move: the evidence of a moved finding is left in its old engagement"); len(recs) != 1 || recs[0].Str("eng") != eng || recs[0].Str("finding") != "F-001" ||
		strings.Contains(out.Text(), "zqname7f3kq") || strings.Contains(out.Text(), p.SHA256) {
		t.Errorf("log:\n%s", out.Text())
	}
	if l := openMoves(t, s); len(l) != 0 {
		t.Errorf("rows %+v", l)
	}
	if err := errors.Join(os.RemoveAll(old), os.WriteFile(old, data, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence("beta", ref.Dir, "zqname7f3kq.pcap", uDora); err != nil || EvidenceHeld(dir, eng, p) {
		t.Errorf("the purge leaves it: %v", err)
	}
}

// Bytes that a finding which stays points at too are in both engagements.
func TestMoveEvidenceShared(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	other, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	addFile(t, s, other.Dir, "same.pcap", data, m17Pen)
	ref := moveTo(t, s, eng, other.Dir, "beta")
	if attachment(t, s, fd, "cap.pcap").Purged || attachmentIn(t, s, "beta", ref.Dir, "same.pcap").Purged {
		t.Error("the bytes are not in both")
	}
	if !EvidenceHeld(dir, eng, p) || !EvidenceHeld(dir, "beta", p) {
		t.Error("the bytes are not held twice")
	}
}

// Two moves in opposite directions wait for each other, but not for ever.
func TestMoveOpposite(t *testing.T) {
	s, _, fd := newFinding(t)
	beside(t, s)
	b, err := s.CreateFinding("beta", "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	at := []FindingRef{{EngID: eng, Dir: fd}, {EngID: "beta", Dir: b.Dir}}
	done := make(chan error, 1)
	go func() {
		for range 20 {
			var wg sync.WaitGroup
			errs := make([]error, 2)
			for i, f := range at {
				wg.Go(func() {
					at[i], errs[i] = s.MoveFinding(f.EngID, f.Dir, map[string]string{eng: "beta", "beta": eng}[f.EngID], false, uDora)
				})
			}
			if wg.Wait(); errors.Join(errs...) != nil {
				done <- errors.Join(errs...)
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("the moves wait for each other")
	}
	if at[0].EngID != eng || at[1].EngID != "beta" {
		t.Errorf("after an even number of moves: %s and %s", at[0].EngID, at[1].EngID)
	}
}

// A step of the workflow and a comment take no lock: they come before the
// move's row, or are refused.
func TestMoveRaces(t *testing.T) {
	s, dir, fd := ready(t)
	beside(t, s)
	if _, err := s.PostChat(eng, fd, chatMsgText("before"), uBob); err != nil {
		t.Fatal(err)
	}
	s.moveStep = func(step string) {
		if step != "row" {
			return
		}
		_, said := s.PostChat(eng, fd, chatMsgText("late"), uBob)
		for what, err := range map[string]error{"a submit": s.Transition(eng, fd, workflow.Submit, "", uAlice), "a comment": said,
			"reviewers": s.SetReviewers(eng, fd, []string{"carol"}, uAlice)} {
			if !errors.Is(err, ErrConflict) {
				t.Errorf("%s: %v", what, err)
			}
		}
	}
	ref := moveTo(t, s, eng, fd, "beta")
	if got := texts(t, s, "beta", ref.Dir); !slices.Equal(got, []string{"before"}) {
		t.Errorf("the comments %q", got)
	}
	if got, err := s.db.Messages(eng, "F-001"); err != nil || len(got) != 0 {
		t.Errorf("left behind: %+v %v", got, err)
	}
	if st, err := s.db.State(eng, "F-001"); err != nil || st.Status == "verification" {
		t.Errorf("the state behind: %+v %v", st, err)
	}
	leftNothing(t, dir, eng, fd)

	// one that came first counts: the finding was approved after the form
	s, dir, fd = ready(t)
	beside(t, s)
	id := load(t, s, fd).F.Meta.ID
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() { _, err := s.MoveFinding(eng, fd, "beta", false, uDora); done <- err }()
	untilWaiting(t, s, unlock, done)
	if err := s.db.TxFor(eng, func(tx *db.Tx) error { return tx.PutState(eng, id, db.State{Status: "withdrawn"}) }); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := <-done; !denied(err) || err.Error() != "F-001 is withdrawn; restore it first" {
		t.Errorf("withdrawn meanwhile: %v", err)
	}
	leftNothing(t, dir, "beta", "F-001-sql-injection")
}

// Evidence that is purged while the move waits is not brought back by it.
func TestMovePurgedMeanwhile(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() { _, err := s.MoveFinding(eng, fd, "beta", false, uDora); done <- err }()
	untilWaiting(t, s, unlock, done)
	if !EvidenceHeld(dir, "beta", p) {
		t.Error("the bytes were not linked before the locks")
	}
	if err := os.Remove(filepath.Join(dir, ".yars", "evidence", eng, p.SHA256)); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !attachmentIn(t, s, "beta", "F-001-sql-injection", "cap.pcap").Purged {
		t.Error("the purged bytes are back")
	}
}

// A move that fails before the finding is there leaves nothing there: no file,
// no bytes, no row, and the number is free. The finding is as it was.
func TestMoveFails(t *testing.T) {
	once := func(fn func()) func() { var o sync.Once; return func() { o.Do(fn) } }
	for name, make := range map[string]func(t *testing.T, s *Store, dir string){
		"the evidence": func(t *testing.T, s *Store, dir string) {
			p := filepath.Join(dir, ".yars", "evidence", "beta")
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Remove(p) })
		},
		"the files": func(t *testing.T, s *Store, dir string) {
			s.moveStep = func(step string) {
				if step == "evidence" {
					p := folderIn(dir, "beta", "F-001-sql-injection")
					if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, nil, 0o600)); err != nil {
						t.Error(err)
					}
				}
			}
		},
		"the commit": func(t *testing.T, s *Store, dir string) { hookIn(t, dir, "beta", "pre-commit", "exit 1") },
		"a push here": func(t *testing.T, s *Store, dir string) {
			s.beforeWrite = once(func() { git(t, repoOf(dir, eng), "commit", "-q", "--allow-empty", "-m", "push") })
		},
		"a push there": func(t *testing.T, s *Store, dir string) {
			s.beforeWrite = once(func() { git(t, repoOf(dir, "beta"), "commit", "-q", "--allow-empty", "-m", "push") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			beside(t, s)
			_, p := withEvidence(t, s, fd, "cap.pcap")
			theirs := fileOf(pcapHead, 7000)
			addFile(t, s, fd, "theirs.pcap", theirs, m17Pen)
			if name != "the evidence" {
				holdBytes(t, dir, "beta", pointerTo(theirs), theirs)
			}
			if _, err := s.PostChat(eng, fd, chatMsgText("hello"), uBob); err != nil {
				t.Fatal(err)
			}
			was := rawFile(t, dir, fd)
			rec := &recorder{}
			s.OnEvent(rec.add)
			make(t, s, dir)
			if ref, err := s.MoveFinding(eng, fd, "beta", false, uDora); err == nil {
				t.Fatalf("moved to %s", ref.Dir)
			}
			leftNothing(t, dir, "beta", "F-001-sql-injection")
			if EvidenceHeld(dir, "beta", p) {
				t.Error("bytes are left there")
			}
			if name != "the evidence" && !EvidenceHeld(dir, "beta", pointerTo(theirs)) {
				t.Error("bytes that were there before are gone")
			}
			if l := openMoves(t, s); len(l) != 0 {
				t.Errorf("rows %+v", l)
			}
			if got := rec.kinds(); len(got) != 0 {
				t.Errorf("events %v", got)
			}
			if !bytes.Equal(rawFile(t, dir, fd), was) || attachment(t, s, fd, "cap.pcap").Purged || !slices.Equal(texts(t, s, eng, fd), []string{"hello"}) {
				t.Error("the finding is not as it was")
			}
			if err := s.UpdateSection(eng, fd, "Impact", "new", "", uAlice); err != nil {
				t.Errorf("a write afterwards: %v", err)
			}
			s.moveStep = nil
			os.Remove(filepath.Join(repoOf(dir, "beta"), ".git", "hooks", "pre-commit"))
			if f, err := s.CreateFinding("beta", "XSS", alice); err != nil || f.F.Meta.ID != "F-001" {
				t.Errorf("the number there: %+v %v", f.F.Meta, err)
			}
		})
	}
}

// git can report an error for a commit that stands: the move goes on.
func TestMoveCommitStands(t *testing.T) {
	for _, e := range []string{"beta", eng} {
		s, dir, fd := newFinding(t)
		beside(t, s)
		_, p := withEvidence(t, s, fd, "cap.pcap")
		// git finds its index.lock gone after it moved the branch
		hookIn(t, dir, e, "reference-transaction", `if [ "$1" = committed ]; then rm -f .git/index.lock; fi`)
		ref := moveTo(t, s, eng, fd, "beta")
		if !EvidenceHeld(dir, "beta", p) || len(openMoves(t, s)) != 0 {
			t.Errorf("%s: the move did not end", e)
		}
		leftNothing(t, dir, eng, fd)
		if out := git(t, repoOf(dir, "beta"), "status", "--porcelain"); out != "" {
			t.Errorf("%s: %s is not whole:\n%s", e, ref.Dir, out)
		}
	}
}

// A move whose old folder is not deleted stays open: the old finding takes no
// write, and the same call ends the move, to the same engagement only.
func TestMoveAgainFinishes(t *testing.T) {
	for _, renamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("renamed %v", renamed), func(t *testing.T) {
			s, dir, fd := newFinding(t)
			beside(t, s)
			if err := s.CreateEngagement(Engagement{ID: "gamma", Name: "G"}, alice); err != nil {
				t.Fatal(err)
			}
			if _, err := s.PostChat(eng, fd, chatMsgText("hello"), uBob); err != nil {
				t.Fatal(err)
			}
			rec := &recorder{}
			s.OnEvent(rec.add)
			remove := hookIn(t, dir, eng, "pre-commit", "exit 1")
			_, err := s.MoveFinding(eng, fd, "beta", false, uDora)
			if !denied(err) || !errors.Is(err, ErrConflict) || err.Error() != "the move of F-001 is not finished; press Move again" {
				t.Fatalf("%v", err)
			}
			if l := openMoves(t, s); len(l) != 1 {
				t.Fatalf("rows %+v", l)
			}
			if out := git(t, repoOf(dir, eng), "status", "--porcelain"); out != "" {
				t.Errorf("the old folder is not whole:\n%s", out)
			}
			if err := s.UpdateSection(eng, fd, "Impact", "new", "", uAlice); !errors.Is(err, ErrConflict) {
				t.Errorf("an edit of the old copy: %v", err)
			}
			if _, err := s.MoveFinding(eng, fd, "gamma", false, uDora); !denied(err) || err.Error() != "F-001 is being moved to beta; pick that" {
				t.Errorf("another engagement: %v", err)
			}
			if len(rec.kinds()) != 0 {
				t.Errorf("events before the end: %v", rec.kinds())
			}
			remove()
			want := "F-001-sql-injection"
			if renamed {
				want = "F-001-injection"
				git(t, repoOf(dir, "beta"), "mv", "findings/F-001-sql-injection", "findings/"+want)
				commitIn(t, s, dir, "beta", "rename")
			}
			ref := moveTo(t, s, eng, fd, "beta")
			if ref.EngID != "beta" || ref.Dir != want || len(openMoves(t, s)) != 0 {
				t.Errorf("%s/%s, open %v", ref.EngID, ref.Dir, openMoves(t, s))
			}
			leftNothing(t, dir, eng, fd)
			if got := texts(t, s, "beta", ref.Dir); !slices.Equal(got, []string{"hello"}) {
				t.Errorf("the comments %q", got)
			}
			msgs, _ := s.Chat("beta", ref.Dir)
			n := 0
			for _, m := range msgs {
				if m.Event == EventMove {
					n++
				}
			}
			if n != 1 || !slices.Equal(rec.kinds(), []string{EventMoved, EventDeleted}) || len(auditOf(t, s, "finding.move")) != 1 {
				t.Errorf("said %d times in the chat, events %v", n, rec.kinds())
			}
		})
	}
}

// waiting moves finding fd to beta, where the deletion of its old folder fails:
// the move waits for its end. remove takes the hindrance away.
func waiting(t *testing.T, s *Store, dir, fd string, addTeam bool) (remove func()) {
	t.Helper()
	remove = hookIn(t, dir, eng, "pre-commit", "exit 1")
	if _, err := s.MoveFinding(eng, fd, "beta", addTeam, uDora); !errors.Is(err, ErrConflict) || len(openMoves(t, s)) != 1 {
		t.Fatalf("the move does not wait: %v", err)
	}
	return remove
}

// A finding moves on only when the move that brought it has ended.
func TestMoveOnWaits(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	if err := s.CreateEngagement(Engagement{ID: "gamma", Name: "G"}, alice); err != nil {
		t.Fatal(err)
	}
	remove := waiting(t, s, dir, fd, false)
	if _, err := s.MoveFinding("beta", fd, "gamma", false, uDora); !denied(err) || err.Error() != "the move that brought F-001 here is not finished; finish it first" {
		t.Errorf("moved on: %v", err)
	}
	leftNothing(t, dir, "gamma", fd)
	remove()
	moveTo(t, s, eng, fd, "beta")
	moveTo(t, s, "beta", fd, "gamma")
	leftNothing(t, dir, eng, fd)
	leftNothing(t, dir, "beta", fd)
}

// Deleted in the new engagement while the move waited, the finding does not
// come back in the old one when Move is pressed again.
func TestMoveAgainDeletedThere(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	remove := waiting(t, s, dir, fd, false)
	git(t, repoOf(dir, "beta"), "rm", "-rq", "findings/"+fd)
	commitIn(t, s, dir, "beta", "gone")
	remove()
	if _, err := s.MoveFinding(eng, fd, "beta", false, uDora); !denied(err) || err.Error() != "F-001 was moved to beta and deleted there since" {
		t.Errorf("%v", err)
	}
	leftNothing(t, dir, eng, fd)
	leftNothing(t, dir, "beta", fd)
	if l := openMoves(t, s); len(l) != 0 {
		t.Errorf("rows %+v", l)
	}
}

// A stop at any step, and the same call again: the finding is there once. After
// the last commit its old folder is gone, and the move is found all the same.
func TestMoveAgainAfterStop(t *testing.T) {
	for _, step := range []string{"row", "evidence", "files", "target", "talk", "source"} {
		t.Run(step, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			beside(t, s)
			if _, err := s.PostChat(eng, fd, chatMsgText("hello"), uBob); err != nil {
				t.Fatal(err)
			}
			stopMove(t, s, step, func() { s.MoveFinding(eng, fd, "beta", false, uDora) })
			if len(openMoves(t, s)) != 1 {
				t.Fatal("no open move")
			}
			cleanTrees(t, s, dir, eng, "beta")
			ref := moveTo(t, s, eng, fd, "beta")
			if got := texts(t, s, "beta", ref.Dir); !slices.Equal(got, []string{"hello"}) {
				t.Errorf("the comments %q", got)
			}
			leftNothing(t, dir, eng, fd)
			if ref.Dir != "F-001-sql-injection" || len(openMoves(t, s)) != 0 {
				t.Errorf("%s, open %v", ref.Dir, openMoves(t, s))
			}
		})
	}
}

// stopMove runs fn, which moves a finding, with a panic after the named step.
func stopMove(t *testing.T, s *Store, step string, fn func()) {
	t.Helper()
	type stopped struct{}
	s.moveStep = func(at string) {
		if at == step {
			panic(stopped{})
		}
	}
	defer func() {
		s.moveStep = nil
		if _, ok := recover().(stopped); !ok {
			t.Fatalf("the move was not stopped after %q", step)
		}
	}()
	fn()
}

// The authors join the new team once. Without that only the author is missed.
func TestMoveTeam(t *testing.T) {
	setup := func(t *testing.T) (*Store, string, string, *recorder) {
		s, dir, fd := newFinding(t)
		beside(t, s)
		accounts(t, s, []config.User{uAlice, {Username: "pen2", Role: "pentester"}, uDora}, "alice", "pen2")
		withCoAuthors(t, s, fd, "pen2")
		rec := &recorder{}
		s.OnEvent(rec.add)
		return s, dir, fd, rec
	}
	on := func(t *testing.T, s *Store) []string {
		l, err := s.db.Members("beta")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	t.Run("not asked", func(t *testing.T) {
		s, dir, fd, _ := setup(t)
		_, p := withEvidence(t, s, fd, "cap.pcap")
		if _, err := s.MoveFinding(eng, fd, "beta", false, uDora); !denied(err) || err.Error() != "alice is not on the team of beta" {
			t.Fatalf("%v", err)
		}
		if EvidenceHeld(dir, "beta", p) || len(openMoves(t, s)) != 0 {
			t.Error("a refused move left something")
		}
		if err := s.AddMembers("beta", []string{"alice"}, uDora); err != nil {
			t.Fatal(err)
		}
		// a co-author who does not see it is named all the same
		ref := moveTo(t, s, eng, fd, "beta")
		if got := on(t, s); !slices.Equal(got, []string{"alice"}) || !slices.Equal(ref.F.Meta.CoAuthors, []string{"pen2"}) {
			t.Errorf("the team %v, co-authors %v", got, ref.F.Meta.CoAuthors)
		}
	})
	// with all, a co-author who is missing is a refusal too, also when an earlier
	// move that never arrived is taken back; one that arrived ends
	for step, arrived := range map[string]bool{"": false, "row": false, "target": true} {
		t.Run("with all, stopped at "+step, func(t *testing.T) {
			s, _, fd, _ := setup(t)
			if err := s.db.AddMembers("beta", "alice"); err != nil {
				t.Fatal(err)
			}
			if step != "" {
				stopMove(t, s, step, func() { s.MoveFinding(eng, fd, "beta", false, uDora) })
			}
			_, err := s.MoveFindingWithAll(eng, fd, "beta", false, uDora)
			var missing *MissingError
			if arrived {
				if err != nil {
					t.Fatal(err)
				}
			} else if !denied(err) || !errors.As(err, &missing) || err.Error() != "pen2: not on the team of beta" {
				t.Fatalf("%v", err)
			}
			if len(openMoves(t, s)) != 0 {
				t.Error("a move waits")
			}
			if arrived {
				return
			}
			if _, err := s.MoveFindingWithAll(eng, fd, "beta", true, uDora); err != nil || !slices.Equal(on(t, s), []string{"alice", "pen2"}) {
				t.Errorf("with the team: %v, %v", err, on(t, s))
			}
		})
	}
	t.Run("asked", func(t *testing.T) {
		s, dir, fd, rec := setup(t)
		remove := hookIn(t, dir, eng, "pre-commit", "exit 1")
		if _, err := s.MoveFinding(eng, fd, "beta", true, uDora); !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
		remove()
		moveTo(t, s, eng, fd, "beta")
		if got := on(t, s); !slices.Equal(got, []string{"alice", "pen2"}) {
			t.Errorf("the team %v", got)
		}
		if got := rec.kinds(); !slices.Equal(got, []string{EventTeam, EventMoved, EventDeleted}) {
			t.Errorf("events %v", got)
		}
		if e := rec.last(EventTeam); e.Eng != "beta" || e.Actor != "dora" || !slices.Equal(e.Added, []string{"alice", "pen2"}) {
			t.Errorf("%+v", e)
		}
		if got := auditOf(t, s, "eng.member.add"); len(got) != 1 || got[0].Target != "beta" || got[0].Detail != "alice, pen2" || got[0].Actor != "dora" {
			t.Errorf("the audit log %+v", got)
		}
	})
	// who was taken off the team since stays off it
	for name, end := range map[string]func(t *testing.T, s *Store, fd string) *Store{
		"pressed again": func(t *testing.T, s *Store, fd string) *Store { moveTo(t, s, eng, fd, "beta"); return s },
		"a start":       func(t *testing.T, s *Store, _ string) *Store { s, _ = restarted(t, s); recovered(t, s); return s },
	} {
		t.Run("taken off, "+name, func(t *testing.T) {
			s, dir, fd, _ := setup(t)
			remove := waiting(t, s, dir, fd, true)
			if err := s.RemoveMember("beta", "alice", uDora); err != nil {
				t.Fatal(err)
			}
			remove()
			s = end(t, s, fd)
			if got := on(t, s); !slices.Equal(got, []string{"pen2"}) || len(openMoves(t, s)) != 0 {
				t.Errorf("the team %v, open %v", got, openMoves(t, s))
			}
			if got := auditOf(t, s, "eng.member.add"); len(got) != 1 || got[0].Detail != "alice, pen2" {
				t.Errorf("the audit log %+v", got)
			}
		})
	}
}

// A finding that comes back gets a new number each time, and keeps its threads.
func TestMoveBackAndForth(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	if _, err := s.PostChat(eng, fd, chatMsgText("hello"), uBob); err != nil {
		t.Fatal(err)
	}
	at := FindingRef{EngID: eng, Dir: fd}
	for _, want := range []string{"beta/F-001", eng + "/F-002", "beta/F-002", eng + "/F-003"} {
		to, id, _ := strings.Cut(want, "/")
		next := moveTo(t, s, at.EngID, at.Dir, to)
		if next.EngID != to || next.F.Meta.ID != id || !slices.Equal(texts(t, s, to, next.Dir), []string{"hello"}) {
			t.Fatalf("%s/%s with %q, want %s", next.EngID, next.F.Meta.ID, texts(t, s, to, next.Dir), want)
		}
		leftNothing(t, dir, at.EngID, at.Dir)
		at = next
	}
}

// A report that was issued with the finding stays as it was issued.
func TestMoveKeepsIssued(t *testing.T) {
	s, dir, fd := ready(t)
	beside(t, s)
	n := finalIssue("1.0", 0)
	was := addIssue(t, s, n)
	moveTo(t, s, eng, fd, "beta")
	if r, b, err := s.IssueFile(eng, "1.0"); err != nil || r != was || !bytes.Equal(b, n.Data) || !strings.Contains(r.Findings, "F-001") {
		t.Errorf("%+v %q %v", r, b, err)
	}
	if is, err := s.db.Issues("beta"); err != nil || len(is) != 0 {
		t.Errorf("the other engagement has %+v %v", is, err)
	}
	if got, err := CheckIssued(dir, s.db); err != nil || len(got) != 0 {
		t.Errorf("%q %v", got, err)
	}
}

// The simple workflow has no teams: nobody is missed.
func TestMoveWithoutReviewersFlow(t *testing.T) {
	s, dir, fd := simpleDraft(t)
	beside(t, s)
	accounts(t, s, []config.User{sAnna, sBen})
	ref := moveTo(t, s, eng, fd, "beta")
	if ref.F.Meta.Status != "draft" || ref.F.Meta.Severity != "high" {
		t.Errorf("%+v", ref.F.Meta)
	}
	leftNothing(t, dir, eng, fd)
	if err := s.Transition("beta", ref.Dir, workflow.Complete, "", sBen); err != nil {
		t.Errorf("complete it there: %v", err)
	}
}

// A finding stays bound to its template and the version it took. That a team
// has seen a newer one is that team's.
func TestMoveKeepsTemplate(t *testing.T) {
	s, _ := withEngagement(t)
	beside(t, s)
	newTemplate(t, s, "hsts", "HSTS")
	ref := fromTpl(t, s, "hsts")
	version := ref.F.Meta.Extra[TemplateCommitKey]
	if err := s.db.TxFor(eng, func(tx *db.Tx) error { return tx.SetTemplateSeen(eng, "F-001", strings.Repeat("a", 40), "bob") }); err != nil {
		t.Fatal(err)
	}
	now := moveTo(t, s, eng, ref.Dir, "beta")
	if now.F.Meta.Extra["template"] != "hsts" || now.F.Meta.Extra[TemplateCommitKey] != version || version == nil {
		t.Errorf("%+v", now.F.Meta)
	}
	if got := seenRow(t, s, now); got != (db.TemplateSeen{}) {
		t.Errorf("seen there: %+v", got)
	}
}

// The names a template put in stay in the text, and OldNames says where. The
// values kept for its next version are the new engagement's from the move on: a
// comparison never writes the first client's name again.
func TestMoveTemplateNames(t *testing.T) {
	for name, x := range map[string]struct {
		to     Engagement
		fields map[string]string
		next   string
	}{
		"another client": {Engagement{ID: "beta", Name: "Beta web", Client: "Beta"}, map[string]string{"client": "Beta", "engagement": "Beta web", "title": "From asked"}, "Now Beta, Beta web"},
		"no client":      {Engagement{ID: "beta", Name: "Beta web"}, map[string]string{"engagement": "Beta web", "title": "From asked"}, "Now {{client}}, Beta web"},
	} {
		s, _ := withEngagement(t)
		if err := s.CreateEngagement(x.to, alice); err != nil {
			t.Fatal(err)
		}
		asked(t, s)
		ref := fromTpl(t, s, "asked")
		if err := s.UpdateSection(eng, ref.Dir, "Remediation", "Tell ACME.", "", alice); err != nil {
			t.Fatal(err)
		}
		if got, want := OldNames(load(t, s, ref.Dir)), []OldName{{"client", "ACME", []string{"Impact", "Remediation"}}, {"engagement", "ACME web", []string{"Impact"}}}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the names %+v", name, got)
		}
		now := moveTo(t, s, eng, ref.Dir, "beta")
		if got := bodyOf(now.F, "Impact"); got != "ACME, ACME web" {
			t.Errorf("%s: the text %q", name, got)
		}
		if got := fieldsOf(t, now); !maps.Equal(got, x.fields) {
			t.Errorf("%s: kept %q", name, got)
		}
		setTplSection(t, s, "asked", "Impact", "Now {{client}}, {{engagement}}")
		if got := tplText(t, tplDiff(t, s, now, "").Next, "Impact"); got != x.next {
			t.Errorf("%s: the next version %q", name, got)
		}
	}
}

// A name that the first move had to drop is there again after a move to an
// engagement that has one. A name that the template does not ask for is not
// added, as at the start.
func TestMoveTemplateNamesBack(t *testing.T) {
	s, _ := withEngagement(t)
	for _, e := range []Engagement{{ID: "bare", Name: "Bare"}, {ID: "beta", Name: "Beta web", Client: "Beta"}} {
		if err := s.CreateEngagement(e, alice); err != nil {
			t.Fatal(err)
		}
	}
	asked(t, s)
	newTemplate(t, s, "one", "One")
	setTplSection(t, s, "one", "Impact", "For {{client}}.")
	for slug, want := range map[string]map[string]string{
		"asked": {"client": "Beta", "engagement": "Beta web", "title": "From asked"},
		"one":   {"client": "Beta"}, // the first move leaves no value at all
	} {
		ref := moveTo(t, s, eng, fromTpl(t, s, slug).Dir, "bare")
		if got := fieldsOf(t, ref); got["client"] != "" {
			t.Errorf("%s: kept without a client %q", slug, got)
		}
		ref = moveTo(t, s, "bare", ref.Dir, "beta")
		if got := fieldsOf(t, ref); !maps.Equal(got, want) {
			t.Errorf("%s: kept %q", slug, got)
		}
		setTplSection(t, s, slug, "Impact", "Now {{client}}")
		if got := tplText(t, tplDiff(t, s, ref, "").Next, "Impact"); got != "Now Beta" {
			t.Errorf("%s: the next version %q", slug, got)
		}
	}
}
