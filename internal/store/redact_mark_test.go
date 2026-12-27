package store

import (
	"bytes"
	"image/color"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/logs"
)

// markCase is a picture shot.png, white, in a finding or in the report, and
// what is done with it.
type markCase struct {
	s      *Store
	dir    string
	path   string // in the engagement's repository
	redact func(data []byte) error
	purge  func() error
	marked func() bool
	now    func() []byte
}

// markCases runs fn for a finding's picture and for a report picture.
func markCases(t *testing.T, fn func(t *testing.T, c markCase)) {
	white := pngBytes(t, color.White)
	t.Run("finding", func(t *testing.T) {
		s, dir, fd := newFinding(t)
		if _, err := s.AddAttachment(eng, fd, "shot.png", white, uAlice); err != nil {
			t.Fatal(err)
		}
		fn(t, markCase{s: s, dir: dir, path: "findings/" + fd + "/attachments/shot.png",
			redact: func(data []byte) error { return s.ReplaceAttachment(eng, fd, "shot.png", data, uAlice) },
			purge:  func() error { return s.PurgeFromHistory(eng, fd, "shot.png", uDora) },
			marked: func() bool { return hasOriginal(t, s, fd, "shot.png") },
			now: func() []byte {
				b, _ := s.ReadAttachment(eng, fd, "attachments/shot.png")
				return b
			}})
	})
	t.Run("report", func(t *testing.T) {
		s, dir := withEngagement(t)
		if _, err := s.AddReportAttachment(eng, "shot.png", white, uAlice); err != nil {
			t.Fatal(err)
		}
		fn(t, markCase{s: s, dir: dir, path: "report/attachments/shot.png",
			redact: func(data []byte) error { return s.RedactReportAttachment(eng, "shot.png", "", data, uAlice) },
			purge:  func() error { return s.PurgeReportAttachment(eng, "shot.png", uDora) },
			marked: func() bool { return reportPic(t, s, "shot.png").HasOriginal },
			now: func() []byte {
				b, _ := s.ReadReportAttachment(eng, "attachments/shot.png")
				return b
			}})
	})
}

// noMarks makes the database refuse every new mark of engagement e, as a full
// disk does, until the result is called.
func noMarks(t *testing.T, s *Store, e string) (again func()) {
	t.Helper()
	do := func(q string) {
		t.Helper()
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	do("CREATE TRIGGER no_marks BEFORE INSERT ON redactions WHEN NEW.eng = '" + e + "' BEGIN SELECT RAISE(ABORT, 'disk full'); END")
	return func() { t.Helper(); do("DROP TRIGGER no_marks") }
}

// Without the mark no page would offer to purge the original: a redaction
// whose mark cannot be stored is refused, and the file is as it was. Once the
// database takes the mark, the redaction and the purge work.
func TestRedactRefusedWithoutMark(t *testing.T) {
	markCases(t, func(t *testing.T, c markCase) {
		white, black := pngBytes(t, color.White), pngBytes(t, color.Black)
		head := last(t, c.dir, "%H")
		old := engGit(t, c.dir, "rev-parse", "HEAD:"+c.path)
		again := noMarks(t, c.s, eng)
		if err := c.redact(black); err == nil {
			t.Error("redacted, and nobody is told that the original is not noted")
		}
		if !bytes.Equal(c.now(), white) || last(t, c.dir, "%H") != head {
			t.Errorf("the file changed: %s", last(t, c.dir, "%s"))
		}
		if st := engGit(t, c.dir, "status", "--porcelain"); st != "" {
			t.Errorf("work tree %q", st)
		}
		again()
		if err := c.redact(black); err != nil {
			t.Fatal(err)
		}
		if !c.marked() {
			t.Fatal("not marked")
		}
		if err := c.purge(); err != nil || hasBlob(t, c.dir, old) || c.marked() {
			t.Fatalf("purge: %v, on disk %v, marked %v", err, hasBlob(t, c.dir, old), c.marked())
		}
	})
}

// A retest's copy whose mark cannot be stored stays as it is and is reported.
func TestRedactReportsCopyWithoutMark(t *testing.T) {
	s, _ := shotFixture(t)
	retestOf(t, s, "rt1", eng)
	retestOf(t, s, "rt2", eng)
	noMarks(t, s, "rt1")
	rd, err := s.RedactAttachment(eng, "F-003-csrf", "shot.png", pngBytes(t, color.Black), uAlice)
	if err != nil || !reflect.DeepEqual(rd, Redaction{Redacted: []string{"rt2"}, Failed: []string{"rt1"}}) {
		t.Fatalf("report %+v %v", rd, err)
	}
	if !bytes.Equal(shotIn(t, s, "rt1"), pngBytes(t, color.White)) {
		t.Fatal("the copy changed")
	}
}

// A server that stops right after the commit of a redaction leaves the mark:
// the purge is offered, and takes the original out.
func TestRedactMarkedAfterStop(t *testing.T) {
	s, dir, fd := newFinding(t)
	if _, err := s.AddAttachment(eng, fd, "shot.png", pngBytes(t, color.White), uAlice); err != nil {
		t.Fatal(err)
	}
	old := engGit(t, dir, "rev-parse", "HEAD:findings/"+fd+"/attachments/shot.png")
	stopAfterCommit(t, s, func() { s.ReplaceAttachment(eng, fd, "shot.png", pngBytes(t, color.Black), uAlice) })
	s2, _ := restarted(t, s)
	recovered(t, s2)
	if b, _ := s2.ReadAttachment(eng, fd, "attachments/shot.png"); !bytes.Equal(b, pngBytes(t, color.Black)) || !hasBlob(t, dir, old) {
		t.Fatal("the redaction is not in, or its original is not in the history")
	}
	if !hasOriginal(t, s2, fd, "shot.png") {
		t.Fatal("not marked: no page offers the purge")
	}
	if err := s2.PurgeFromHistory(eng, fd, "shot.png", uDora); err != nil || hasBlob(t, dir, old) || hasOriginal(t, s2, fd, "shot.png") {
		t.Fatalf("purge: %v, on disk %v", err, hasBlob(t, dir, old))
	}
}

// A stop between the mark and the commit leaves a mark too many, and so does a
// commit that fails while the database does not take the mark back. The file
// is as it was: it can be redacted, and a purge finds nothing old, takes the
// mark and is no purge in the audit log.
func TestRedactMarkWithoutCommit(t *testing.T) {
	markCases(t, func(t *testing.T, c markCase) {
		lg, out := logs.NewRecorder()
		c.s.Logger = lg
		if _, err := c.s.DB().Exec("CREATE TRIGGER keep_marks BEFORE DELETE ON redactions BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
			t.Fatal(err)
		}
		allow := hookIn(t, c.dir, eng, "pre-commit", "exit 1")
		if err := c.redact(pngBytes(t, color.Black)); err == nil {
			t.Fatal("redacted without a commit")
		}
		allow()
		if !bytes.Equal(c.now(), pngBytes(t, color.White)) || !c.marked() {
			t.Fatalf("as it was %v, marked %v", bytes.Equal(c.now(), pngBytes(t, color.White)), c.marked())
		}
		if len(out.With("the mark of a redaction that failed is not taken back")) != 1 || strings.Contains(out.Text(), "shot") {
			t.Errorf("log:\n%s", out.Text())
		}
		if err := c.purge(); err != nil || c.marked() || len(purges(t, c.s)) != 0 {
			t.Fatalf("a purge with nothing old: %v, marked %v, in the audit log %+v", err, c.marked(), purges(t, c.s))
		}
		if err := c.redact(pngBytes(t, color.Black)); err != nil || !c.marked() {
			t.Fatalf("redacted after it: %v, marked %v", err, c.marked())
		}
	})
}

// A redaction whose commit fails leaves the mark as it was: none, that of the
// redaction before, or that of one whose original is purged. When git reports
// an error for a commit that stands, the original is in the history, and the
// mark stays.
func TestRedactFailedKeepsMarkAsItWas(t *testing.T) {
	markCases(t, func(t *testing.T, c markCase) {
		black := pngBytes(t, color.Black)
		fails := func(what string, marked bool) {
			t.Helper()
			allow := hookIn(t, c.dir, eng, "pre-commit", "exit 1")
			defer allow()
			if err := c.redact(pngBytes(t, color.Gray{Y: 64})); err == nil {
				t.Fatalf("%s: redacted without a commit", what)
			}
			if c.marked() != marked {
				t.Errorf("%s: marked %v", what, !marked)
			}
		}
		fails("never redacted", false)
		if err := c.redact(black); err != nil {
			t.Fatal(err)
		}
		fails("redacted", true)
		if err := c.purge(); err != nil {
			t.Fatal(err)
		}
		fails("purged", false)

		old := engGit(t, c.dir, "rev-parse", "HEAD:"+c.path)
		allow := hookIn(t, c.dir, eng, "reference-transaction", `if [ "$1" = committed ]; then rm -f .git/index.lock; fi`)
		if err := c.redact(pngBytes(t, color.Gray{Y: 32})); err == nil {
			t.Fatal("git reported no error")
		}
		allow()
		if now := engGit(t, c.dir, "rev-parse", "HEAD:"+c.path); now == old {
			t.Fatal("the commit does not stand")
		}
		if !c.marked() {
			t.Error("the original is in the history without a mark")
		}
	})
}
