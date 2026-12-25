package store

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/workflow"
)

// reportDir is the report folder of the test engagement on disk.
func reportDir(dir string) string { return filepath.Join(dir, "engagements", eng, "report") }

// reportPic is the listed report picture name.
func reportPic(t *testing.T, s *Store, name string) Attachment {
	t.Helper()
	as, err := s.ReportAttachments(eng)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no report picture %s in %+v", name, as)
	return Attachment{}
}

func jpegBytes(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, 4, 4)), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gifBytes(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := gif.Encode(&b, image.NewGray(image.Rect(0, 0, 4, 4)), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReportAttachmentAdd(t *testing.T) {
	s, dir := withAlice(t)
	white := pngBytes(t, color.White)
	head := last(t, dir, "%H")
	pointer := Pointer{SHA256: strings.Repeat("a", 64), Size: 5}.Bytes()
	for what, tc := range map[string]struct {
		data []byte
		want error
	}{
		"text":      {[]byte("GET / HTTP/1.1\r\n\r\n"), errReportPicture},
		"pdf":       {[]byte("%PDF-1.7\n"), errReportPicture},
		"pointer":   {pointer, errReportPicture},
		"nothing":   {nil, errReportPicture},
		"too large": {append(bytes.Clone(white), make([]byte, MaxAttachment+1-len(white))...), ErrTooLarge},
	} {
		if _, err := s.AddReportAttachment(eng, "shot.png", tc.data, m17Pen); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := s.AddReportAttachment("nope", "shot.png", white, m17Pen); !errors.Is(err, ErrNotFound) {
		t.Errorf("no engagement: %v", err)
	}
	if _, err := os.Stat(reportDir(dir)); !os.IsNotExist(err) || last(t, dir, "%H") != head {
		t.Fatalf("a refused picture left something: %v, %s", err, last(t, dir, "%s"))
	}
	if as, err := s.ReportAttachments(eng); err != nil || len(as) != 0 {
		t.Fatalf("list of none: %+v %v", as, err)
	}

	for _, tc := range []struct {
		upload string
		data   []byte
		want   string
	}{
		{"../shot.png", white, "shot.png"},
		{"shot.png", white, "shot-2.png"},
		{"pic.webp", webpBytes(t), "pic.png"},
		{"scan.txt", white, "scan.png"},
		{"scan", white, "scan-2.png"},
		{"photo.jpg", white, "photo.png"},
		{"photo.JPEG", jpegBytes(t), "photo.JPEG"},
		{"photo.png", jpegBytes(t), "photo.jpg"},
		{"loop.png", gifBytes(t), "loop.gif"},
	} {
		name, err := s.AddReportAttachment(eng, tc.upload, tc.data, m17Pen)
		if err != nil || name != tc.want {
			t.Fatalf("%s: stored as %q, %v; want %s", tc.upload, name, err, tc.want)
		}
		if got := last(t, dir, "%an|%s"); got != "alice|report: attach "+name {
			t.Errorf("%s: commit %q", tc.upload, got)
		}
		if a := reportPic(t, s, name); !a.Image || a.Size == 0 || a.HasOriginal {
			t.Errorf("%s: listed as %+v", tc.upload, a)
		}
	}
	if b, err := os.ReadFile(filepath.Join(reportDir(dir), "attachments", "shot.png")); err != nil || !bytes.Equal(b, white) {
		t.Fatalf("on disk: %v", err)
	}
	if b, err := s.ReadReportAttachment(eng, "attachments/shot.png"); err != nil || !bytes.Equal(b, white) {
		t.Fatalf("read: %v", err)
	}
	for _, bad := range []string{"shot.png", "attachments/../../engagement.yaml", "attachments/a/b.png", "attachments/none.png"} {
		if _, err := s.ReadReportAttachment(eng, bad); !errors.Is(err, ErrNotFound) {
			t.Errorf("read %s: %v", bad, err)
		}
	}
	// a file of no plain name or a folder beside them is not listed
	n, _ := s.ReportAttachments(eng)
	os.WriteFile(filepath.Join(reportDir(dir), "attachments", ".hidden.png"), white, 0o600)
	os.Mkdir(filepath.Join(reportDir(dir), "attachments", "folder.png"), 0o700)
	if as, err := s.ReportAttachments(eng); err != nil || len(as) != len(n) {
		t.Fatalf("list %+v %v", as, err)
	}
}

// A commit git refuses leaves no file, and none of the folders made for it.
func TestReportAttachmentCommitFails(t *testing.T) {
	s, dir := withAlice(t)
	lock := filepath.Join(dir, "engagements", eng, ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), m17Pen); err == nil {
		t.Fatal("stored without a commit")
	}
	if _, err := os.Stat(reportDir(dir)); !os.IsNotExist(err) {
		t.Fatalf("the folder stays: %v", err)
	}
	os.Remove(lock)
	if err := s.UpdateReportSection(eng, "Scope", "x", "", alice); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(lock, nil, 0o600)
	if _, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), m17Pen); err == nil {
		t.Fatal("stored without a commit")
	}
	os.Remove(lock)
	if ents, err := os.ReadDir(reportDir(dir)); err != nil || len(ents) != 1 {
		t.Fatalf("report folder: %v %v", ents, err)
	}
}

func TestReportAttachmentArchived(t *testing.T) {
	s, dir := withAlice(t)
	name, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), m17Pen)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddReportAttachment(eng, "b.png", pngBytes(t, color.White), uDora); !errors.Is(err, ErrArchived) {
		t.Errorf("add: %v", err)
	}
	if err := s.RedactReportAttachment(eng, name, "", pngBytes(t, color.Black), uDora); !errors.Is(err, ErrArchived) {
		t.Errorf("redact: %v", err)
	}
	if st := engGit(t, dir, "status", "--porcelain"); st != "" {
		t.Fatalf("work tree %q", st)
	}
}

func TestReportAttachmentRedact(t *testing.T) {
	s, dir := withAlice(t)
	white, black := pngBytes(t, color.White), pngBytes(t, color.Black)
	name, err := s.AddReportAttachment(eng, "shot.png", white, m17Pen)
	if err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	for what, tc := range map[string]struct {
		name, base string
		data       []byte
		want       error
	}{
		"stale base": {name, BodyHash(string(black)), black, ErrConflict},
		"a text":     {name, "", []byte("text"), errReportPicture},
		"too large":  {name, "", make([]byte, MaxAttachment+1), ErrTooLarge},
		"no file":    {"none.png", "", black, ErrNotFound},
		"a path":     {"../scope.md", "", black, ErrNotFound},
		"the same":   {name, BodyHash(string(white)), white, nil},
	} {
		if err := s.RedactReportAttachment(eng, tc.name, tc.base, tc.data, m17Pen); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if b, _ := s.ReadReportAttachment(eng, "attachments/"+name); !bytes.Equal(b, white) || last(t, dir, "%H") != head {
		t.Fatalf("a refused redaction changed the picture (%s)", last(t, dir, "%s"))
	}
	if reportPic(t, s, name).HasOriginal {
		t.Fatal("marked without a redaction")
	}
	if err := s.RedactReportAttachment(eng, name, BodyHash(string(white)), black, m17Pen); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.ReadReportAttachment(eng, "attachments/"+name); !bytes.Equal(b, black) {
		t.Fatal("not replaced")
	}
	if got := last(t, dir, "%an|%s"); got != "alice|report: redact "+name {
		t.Fatalf("commit %q", got)
	}
	if !reportPic(t, s, name).HasOriginal {
		t.Fatal("no mark for the original in history")
	}
}

// A finding can have the ID "report" (a push gives it any): the mark of a
// report picture is not that of its file of the same name.
func TestReportAttachmentMarkIsNoFindings(t *testing.T) {
	s, dir := withAlice(t)
	fd := filepath.Join(dir, "engagements", eng, "findings", "report")
	if err := os.MkdirAll(fd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fd, "finding.md"), []byte("---\nid: report\ntitle: XSS\nauthor: alice\n---\n\n## Description\n\nx\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commitAs(t, dir, "add", "findings/report/finding.md")
	commitAs(t, dir, "commit", "-q", "-m", "pushed")
	s.Invalidate(eng)
	if _, err := s.AddAttachment(eng, "report", "shot.png", pngBytes(t, color.White), m17Pen); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), m17Pen); err != nil {
		t.Fatal(err)
	}
	if err := s.RedactReportAttachment(eng, "shot.png", "", pngBytes(t, color.Black), m17Pen); err != nil {
		t.Fatal(err)
	}
	if hasOriginal(t, s, "report", "shot.png") {
		t.Fatal("the finding's file has the report picture's mark")
	}
}

// redactedReport is redacted for a report picture, shot.png.
func redactedReport(t *testing.T) (s *Store, dir, oldBlob, curBlob string) {
	t.Helper()
	s, dir = withAlice(t)
	name, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), uAlice)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RedactReportAttachment(eng, name, "", pngBytes(t, color.Black), uAlice); err != nil {
		t.Fatal(err)
	}
	const p = "report/attachments/shot.png"
	return s, dir, engGit(t, dir, "rev-parse", "HEAD~1:"+p), engGit(t, dir, "rev-parse", "HEAD:"+p)
}

func TestPurgeReportAttachment(t *testing.T) {
	s, dir, oldBlob, curBlob := redactedReport(t)
	var told []Change
	s.OnChange(func(c Change) { told = append(told, c) })
	if err := s.PurgeReportAttachment(eng, "shot.png", uDora); err != nil {
		t.Fatal(err)
	}
	if hasBlob(t, dir, oldBlob) || !hasBlob(t, dir, curBlob) {
		t.Fatalf("old kept %v, current kept %v", hasBlob(t, dir, oldBlob), hasBlob(t, dir, curBlob))
	}
	if reportPic(t, s, "shot.png").HasOriginal {
		t.Fatal("still marked after the purge")
	}
	if b, err := s.DB().PurgedBlobs(eng); err != nil || b[oldBlob] != "shot.png" {
		t.Fatalf("purged blobs %v %v", b, err)
	}
	// again is no error, and no second row
	if err := s.PurgeReportAttachment(eng, "shot.png", uDora); err != nil {
		t.Fatal(err)
	}
	n := 0
	l, _ := s.DB().AuditLog(10)
	for _, r := range l {
		if r.Action == "attachment.purge" {
			n++
			if r.Target != eng+"/report/shot.png" || r.Actor != "dora" {
				t.Fatalf("audit %+v", r)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d audit rows: %+v", n, l)
	}
	if len(told) != 0 {
		t.Fatalf("a finding's page was told: %+v", told)
	}
	if err := s.PurgeReportAttachment(eng, "none.png", uDora); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such picture: %v", err)
	}
}

func TestPurgeReportAttachmentRoles(t *testing.T) {
	s, dir, oldBlob, _ := redactedReport(t)
	for _, u := range []config.User{uAlice, uBob} {
		if err := s.PurgeReportAttachment(eng, "shot.png", u); !denied(err) {
			t.Fatalf("%s: %v", u.Username, err)
		}
	}
	if err := s.PurgeReportAttachment(eng, "../scope.md", uDora); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a path: %v", err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeReportAttachment(eng, "shot.png", uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("archived: %v", err)
	}
	if !hasBlob(t, dir, oldBlob) {
		t.Fatal("a refused purge removed the original")
	}

	simple, _, _ := simpleDraft(t)
	if _, err := simple.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), sBen); err != nil {
		t.Fatal(err)
	}
	if err := simple.RedactReportAttachment(eng, "shot.png", "", pngBytes(t, color.Black), sBen); err != nil {
		t.Fatal(err)
	}
	if err := simple.PurgeReportAttachment(eng, "shot.png", sBen); err != nil {
		t.Fatalf("simple workflow: %v", err)
	}
}

// The original is still the current file of a finding: the purge says where
// and changes nothing. The finding's purge says it of a report picture.
func TestPurgeReportAttachmentElsewhere(t *testing.T) {
	s, dir, oldBlob, _ := redactedReport(t)
	f, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAttachment(eng, f.Dir, "copy.png", pngBytes(t, color.White), uAlice); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	var e *gitrepo.ElsewhereError
	if err := s.PurgeReportAttachment(eng, "shot.png", uDora); !errors.As(err, &e) || e.At != "findings/"+f.Dir+"/attachments/copy.png" {
		t.Fatalf("purge with a copy: %v", err)
	}
	if last(t, dir, "%H") != head || !hasBlob(t, dir, oldBlob) || !reportPic(t, s, "shot.png").HasOriginal {
		t.Fatal("a refused purge changed something")
	}

	if err := s.ReplaceAttachment(eng, f.Dir, "copy.png", pngBytes(t, color.Gray{Y: 64}), uAlice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddReportAttachment(eng, "again.png", pngBytes(t, color.White), uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeFromHistory(eng, f.Dir, "copy.png", uDora); !errors.As(err, &e) || e.At != "report/attachments/again.png" {
		t.Fatalf("a finding's purge with a report picture: %v", err)
	}
}

func TestReportAttachmentKeepsStatus(t *testing.T) {
	s, _, fd := ready(t)
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	if err := s.db.AddMembers(eng, "alice"); err != nil {
		t.Fatal(err)
	}
	was := stateOf(t, s, fd)
	name, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), uAlice)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RedactReportAttachment(eng, name, "", pngBytes(t, color.Black), uAlice); err != nil {
		t.Fatal(err)
	}
	if now := stateOf(t, s, fd); now.Status != "verification" || !reflect.DeepEqual(now, was) {
		t.Fatalf("state %+v, was %+v", now, was)
	}
}

func TestCheckReportAttachment(t *testing.T) {
	white := pngBytes(t, color.White)
	for what, tc := range map[string]struct {
		name string
		data []byte
		exec bool
		says string // "": accepted
	}{
		"png":        {"shot.png", white, false, ""},
		"jpeg":       {"shot.JPG", jpegBytes(t), false, ""},
		"webp":       {"shot.webp", webpBytes(t), false, ""},
		"executable": {"shot.png", white, true, "cannot be executable"},
		"folder":     {"a/shot.png", white, false, "(no folders)"},
		"parent":     {"../shot.png", white, false, "(no folders)"},
		"text":       {"notes.png", []byte("notes"), false, "report pictures are"},
		"pcap":       {"dump.png", []byte("\xd4\xc3\xb2\xa1\x02\x00\x04\x00"), false, "report pictures are"},
		"pointer":    {"dump.png", Pointer{SHA256: strings.Repeat("a", 64), Size: 5}.Bytes(), false, "report pictures are"},
		"ending":     {"shot.txt", white, false, "ends in .png, .jpg"},
		"no ending":  {"shot", white, false, "ends in .png, .jpg"},
		"too large":  {"shot.png", make([]byte, MaxAttachment+1), false, "larger than 10 MB"},
	} {
		err := CheckReportAttachment(tc.name, tc.data, tc.exec)
		if tc.says == "" {
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
			continue
		}
		if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v, want %q", what, err, tc.says)
		}
	}
}

func TestReportAttachmentSimple(t *testing.T) {
	s, dir, _ := simpleDraft(t)
	name, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), sBen)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RedactReportAttachment(eng, name, "", pngBytes(t, color.Black), sBen); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%an|%s"); got != "ben|report: redact shot.png" {
		t.Fatalf("commit %q", got)
	}
}

func TestRetestTakesNoReportPictures(t *testing.T) {
	s, _ := srcFixture(t)
	if _, err := s.AddReportAttachment(eng, "shot.png", pngBytes(t, color.White), uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if as, err := s.ReportAttachments("rt"); err != nil || len(as) != 0 {
		t.Fatalf("the retest has %+v %v", as, err)
	}
}
