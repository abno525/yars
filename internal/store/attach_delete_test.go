package store

import (
	"errors"
	"image/color"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/workflow"
)

// refusedFor fails t unless err is a refusal with these words.
func refusedFor(t *testing.T, what string, err error, words string) {
	t.Helper()
	var d *workflow.Denied
	if !errors.As(err, &d) || d.Reason != words {
		t.Errorf("%s: %v, want %q", what, err, words)
	}
}

// names are the finding's attachments as they are listed.
func attachmentNames(t *testing.T, s *Store, fd string) string {
	t.Helper()
	as, err := s.Attachments(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range as {
		out = append(out, a.Name)
	}
	return strings.Join(out, " ")
}

// A deleted attachment goes in a commit of its own by who pressed Delete; the
// history keeps it, and the pages and webhooks hear of the change.
func TestDeleteAttachment(t *testing.T) {
	s, dir, fd := newFinding(t)
	for _, n := range []string{"shot.png", "other.png"} {
		if _, err := s.AddAttachment(eng, fd, n, pngBytes(t, color.White), uAlice); err != nil {
			t.Fatal(err)
		}
	}
	p := "findings/" + fd + "/attachments/shot.png"
	blob := engGit(t, dir, "rev-parse", "HEAD:"+p)
	var told []Change
	s.OnChange(func(c Change) { told = append(told, c) })
	if err := s.DeleteAttachment(eng, fd, "shot.png", uAlice); err != nil {
		t.Fatal(err)
	}
	if got := attachmentNames(t, s, fd); got != "other.png" {
		t.Errorf("left: %s", got)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: delete shot.png" {
		t.Errorf("commit %q", got)
	}
	if got := engGit(t, dir, "show", "--name-status", "--format=", "HEAD"); got != "D\t"+p {
		t.Errorf("the commit holds %q", got)
	}
	if !hasBlob(t, dir, blob) {
		t.Error("the history lost the file")
	}
	if st := engGit(t, dir, "status", "--porcelain"); st != "" {
		t.Errorf("work tree %q", st)
	}
	if len(told) != 1 || told[0].Fid != "F-001" || told[0].Kind != ChangeContent {
		t.Errorf("told %+v", told)
	}
	// its name is free again
	if n, err := s.AddAttachment(eng, fd, "shot.png", pngBytes(t, color.Black), uAlice); err != nil || n != "shot.png" {
		t.Errorf("the name again: %q %v", n, err)
	}
	head := last(t, dir, "%H")
	for _, bad := range []string{"none.png", "../finding.md", "", "."} {
		if err := s.DeleteAttachment(eng, fd, bad, uAlice); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if last(t, dir, "%H") != head {
		t.Error("a refused delete made a commit")
	}
}

// A file that the saved text names stays: without it the report would show a
// gap. A name that only begins the same does not count.
func TestDeleteAttachmentInText(t *testing.T) {
	s, _, fd := newFinding(t)
	for n, data := range map[string][]byte{"shot.png": pngBytes(t, color.White), "my_shot.png": pngBytes(t, color.White), "log.txt": []byte("a log\n"), "a.png": pngBytes(t, color.White)} {
		if _, err := s.AddAttachment(eng, fd, n, data, uAlice); err != nil {
			t.Fatal(err)
		}
	}
	for text, name := range map[string]string{
		"![s](attachments/shot.png)":             "shot.png",
		"see attachments/shot.png.":              "shot.png",
		"[l](attachments/log.txt)":               "log.txt",
		`![s](attachments/my\_shot.png)`:         "my_shot.png",
		"![s](attachments/shot.png \"a title\")": "shot.png",
		"![s](attachments/my&#95;shot.png)":      "my_shot.png",
	} {
		if err := s.UpdateSection(eng, fd, "Impact", text, "", uAlice); err != nil {
			t.Fatal(err)
		}
		refusedFor(t, text, s.DeleteAttachment(eng, fd, name, uAlice), "the text uses "+name+"; take it out first")
	}
	if err := s.UpdateSection(eng, fd, "Impact", "![s](attachments/a.png.txt) and a.png", "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAttachment(eng, fd, "a.png", uAlice); err != nil {
		t.Errorf("only a longer name is in the text: %v", err)
	}
}

// What only a purge takes away goes first: after Delete no Purge finds the
// file, so an unredacted original would stay in the history.
func TestDeleteAttachmentWithOriginal(t *testing.T) {
	s, _, fd, name, _, _ := redacted(t)
	refusedFor(t, "redacted", s.DeleteAttachment(eng, fd, name, uDora), "an earlier version of "+name+" is in the history; purge it first")
	if err := s.PurgeFromHistory(eng, fd, name, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAttachment(eng, fd, name, uAlice); err != nil {
		t.Errorf("after the purge: %v", err)
	}
}

// The last pointer to evidence stays while the server holds the bytes: nothing
// on the pages would lead to them. Another pointer to the same bytes, in this
// finding or in another one, can go.
func TestDeleteEvidence(t *testing.T) {
	s, _, fd := newFinding(t)
	second, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	const pdf = "%PDF-1.7\nevidence"
	for _, x := range []struct{ dir, name string }{{fd, "r.pdf"}, {fd, "again.pdf"}, {second.Dir, "theirs.pdf"}} {
		if _, err := s.AddFile(eng, x.dir, x.name, strings.NewReader(pdf), uAlice); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []struct{ dir, name string }{{fd, "again.pdf"}, {second.Dir, "theirs.pdf"}} {
		if err := s.DeleteAttachment(eng, x.dir, x.name, uAlice); err != nil {
			t.Fatalf("%s, with another pointer: %v", x.name, err)
		}
	}
	refusedFor(t, "the last one", s.DeleteAttachment(eng, fd, "r.pdf", uDora), "the server holds r.pdf; purge it first")
	if a := attachment(t, s, fd, "r.pdf"); a.Purged {
		t.Fatal("the bytes are gone")
	}
	if err := s.PurgeEvidence(eng, fd, "r.pdf", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAttachment(eng, fd, "r.pdf", uAlice); err != nil {
		t.Errorf("purged: %v", err)
	}
	if got := attachmentNames(t, s, fd); got != "" {
		t.Errorf("left: %s", got)
	}
}

// A finding that was moved here is the only way to the bytes its old
// engagement holds: its last pointer stays, whoever else here has the file.
func TestDeleteEvidenceMoved(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	addFile(t, s, fd, "again.pcap", data, uAlice)
	ref := moveTo(t, s, eng, fd, "beta")
	leftIn(t, dir, p, data, eng)
	joins(t, s, "beta", "alice")
	other, err := s.CreateFinding("beta", "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile("beta", other.Dir, "same.pcap", strings.NewReader(string(data)), uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAttachment("beta", ref.Dir, "again.pcap", uAlice); err != nil {
		t.Errorf("one of its two: %v", err)
	}
	refusedFor(t, "its last one", s.DeleteAttachment("beta", ref.Dir, "cap.pcap", uAlice), "the server holds cap.pcap; purge it first")
	if err := s.DeleteAttachment("beta", other.Dir, "same.pcap", uAlice); err != nil {
		t.Errorf("the one that was always here: %v", err)
	}

	// bytes that came here after the move are in no other engagement: any
	// pointer to them here will do
	const pdf = "%PDF-1.7\nevidence"
	for _, dir := range []string{ref.Dir, other.Dir} {
		if _, err := s.AddFile("beta", dir, "later.pdf", strings.NewReader(pdf), uAlice); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteAttachment("beta", ref.Dir, "later.pdf", uAlice); err != nil {
		t.Errorf("one of two that came later: %v", err)
	}
	refusedFor(t, "the last that came later", s.DeleteAttachment("beta", other.Dir, "later.pdf", uAlice), "the server holds later.pdf; purge it first")
}

// Attachments of another finding that cannot be read are no pointer: the page of
// this one opens, and its evidence stays.
func TestDeleteEvidenceBesideUnreadable(t *testing.T) {
	s, dir, fd := newFinding(t)
	withEvidence(t, s, fd, "cap.pcap")
	other, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "engagements", eng, "findings", other.Dir, "attachments"), []byte("no folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	refusedFor(t, "the last readable one", s.DeleteAttachment(eng, fd, "cap.pcap", uAlice), "the server holds cap.pcap; purge it first")
}

// An empty file is a file: it is stored, not taken for a delete.
func TestAddEmptyAttachment(t *testing.T) {
	s, _, fd := newFinding(t)
	if _, err := s.AddAttachment(eng, fd, "empty.txt", nil, uAlice); err != nil {
		t.Fatal(err)
	}
	if a := attachment(t, s, fd, "empty.txt"); a.Size != 0 {
		t.Errorf("%+v", a)
	}
	if _, err := s.AddAttachment(eng, fd, "notes.txt", []byte("secret"), uAlice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedactAttachment(eng, fd, "notes.txt", nil, uAlice); err != nil {
		t.Fatal(err)
	}
	if a := attachment(t, s, fd, "notes.txt"); a.Size != 0 || !a.HasOriginal {
		t.Errorf("redacted: %+v", a)
	}
}

// Whoever may edit the finding deletes, as they add: in verification the
// sign-offs go, a complete finding is a director's, an archived one nobody's.
func TestDeleteAttachmentRights(t *testing.T) {
	s, dir, fd := ready(t)
	for _, n := range []string{"a.png", "b.png", "c.png"} {
		if _, err := s.AddAttachment(eng, fd, n, pngBytes(t, color.White), uAlice); err != nil {
			t.Fatal(err)
		}
	}
	s.Transition(eng, fd, workflow.Submit, "", uAlice)
	signed := func() {
		t.Helper()
		if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
			t.Fatal(err)
		}
	}
	signed()
	if err := s.DeleteAttachment(eng, fd, "a.png", uAlice); err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "verification" || len(m.ClearedBy) != 0 {
		t.Errorf("in verification: %s, cleared %v", m.Status, m.ClearedBy)
	}
	signed()
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	if err := s.DeleteAttachment(eng, fd, "b.png", uAlice); !denied(err) {
		t.Errorf("a pentester on a complete finding: %v", err)
	}
	if last(t, dir, "%H") != head {
		t.Error("a refused delete made a commit")
	}
	if err := s.DeleteAttachment(eng, fd, "b.png", uDora); err != nil {
		t.Errorf("a director on a complete finding: %v", err)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "complete" || !reflect.DeepEqual(m.ClearedBy, []string{"bob"}) {
		t.Errorf("complete, after a delete: %s, cleared %v", m.Status, m.ClearedBy)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAttachment(eng, fd, "c.png", uDora); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
}

// A commit git refuses leaves the file where it was.
func TestDeleteAttachmentCommitFails(t *testing.T) {
	s, dir, fd := newFinding(t)
	if _, err := s.AddAttachment(eng, fd, "shot.png", pngBytes(t, color.White), uAlice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), uAlice); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "engagements", eng, ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAttachment(eng, fd, "shot.png", uAlice); err == nil {
		t.Error("deleted without a commit")
	}
	if err := s.DeleteReportAttachment(eng, "shot.png", uAlice); err == nil {
		t.Error("a report picture deleted without a commit")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if got := attachmentNames(t, s, fd); got != "shot.png" {
		t.Errorf("left: %q", got)
	}
	reportPic(t, s, "shot.png")
	if st := engGit(t, dir, "status", "--porcelain"); st != "" {
		t.Errorf("work tree %q", st)
	}
}

// KeptAttachments tells the pages which Delete is off, and why, in the words a
// refusal has.
func TestKeptAttachments(t *testing.T) {
	s, _, fd := newFinding(t)
	for _, n := range []string{"free.png", "used.png", "redacted.png"} {
		if _, err := s.AddAttachment(eng, fd, n, pngBytes(t, color.White), uAlice); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"one.pdf", "two.pdf"} {
		if _, err := s.AddFile(eng, fd, n, strings.NewReader("%PDF-1.7\n"+n), uAlice); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ReplaceAttachment(eng, fd, "redacted.png", pngBytes(t, color.Black), uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence(eng, fd, "two.pdf", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSection(eng, fd, "Impact", "![s](attachments/used.png)", "", uAlice); err != nil {
		t.Fatal(err)
	}
	ref := load(t, s, fd)
	as, err := s.AttachmentsOf(ref)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.KeptAttachments(ref, as)
	want := map[string]string{
		"used.png":     "the text uses used.png; take it out first",
		"redacted.png": "an earlier version of redacted.png is in the history; purge it first",
		"one.pdf":      "the server holds one.pdf; purge it first",
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v %v, want %v", got, err, want)
	}
}

// A report picture goes the same way: not while a section shows it, nor while
// its original is in the history.
func TestDeleteReportAttachment(t *testing.T) {
	s, dir, _, _ := redactedReport(t)
	refusedFor(t, "redacted", s.DeleteReportAttachment(eng, "shot.png", uDora), "an earlier version of shot.png is in the history; purge it first")
	if err := s.PurgeReportAttachment(eng, "shot.png", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateReportSection(eng, "Scope", "![s](attachments/shot.png)", "", uAlice); err != nil {
		t.Fatal(err)
	}
	const used = "the text uses shot.png; take it out first"
	refusedFor(t, "in a section", s.DeleteReportAttachment(eng, "shot.png", uDora), used)
	as, err := s.ReportAttachments(eng)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.KeptReportAttachments(eng, as); err != nil || !reflect.DeepEqual(got, map[string]string{"shot.png": used}) {
		t.Errorf("kept %v %v", got, err)
	}
	if err := s.UpdateReportSection(eng, "Scope", "none", "", uAlice); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"none.png", "../scope.md", ""} {
		if err := s.DeleteReportAttachment(eng, bad, uAlice); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := s.DeleteReportAttachment(eng, "shot.png", uAlice); err != nil {
		t.Fatal(err)
	}
	if as, err := s.ReportAttachments(eng); err != nil || len(as) != 0 {
		t.Errorf("left %+v %v", as, err)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|report: delete shot.png" {
		t.Errorf("commit %q", got)
	}
	if _, err := s.AddReportAttachment(eng, "b.png", pngBytes(t, color.White), uAlice); err != nil {
		t.Fatal(err)
	}
	// one that a stop left before its commit goes without one: git has none
	head, left := last(t, dir, "%H"), filepath.Join(dir, reportAttachDir(eng), "left.png")
	if err := os.WriteFile(left, pngBytes(t, color.Black), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteReportAttachment(eng, "left.png", uAlice); err != nil {
		t.Errorf("a picture in no commit: %v", err)
	}
	if _, err := os.Lstat(left); !errors.Is(err, os.ErrNotExist) || last(t, dir, "%H") != head {
		t.Errorf("a picture in no commit is there (%v), or its removal made a commit", err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteReportAttachment(eng, "b.png", uDora); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
}
