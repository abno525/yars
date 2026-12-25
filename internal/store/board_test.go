package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
)

var (
	bPen = config.User{Username: "alice", Role: "pentester"}
	bRev = config.User{Username: "bob", Role: "reviewer"}
	bDir = config.User{Username: "dora", Role: "director", IsAdmin: true}
)

func boardNote(t *testing.T, s *Store, title, host, state string) Note {
	t.Helper()
	n, err := s.CreateNote(eng, title, host, state, "Seen on **"+host+"**.", bPen)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func fieldOf(err error) string {
	var fe *FieldError
	if errors.As(err, &fe) {
		return fe.Field
	}
	return ""
}

// Who may not see an engagement reads nothing of its board.
func TestBoardAsksWho(t *testing.T) {
	s, _ := withEngagement(t)
	boardNote(t, s, "Open port", "a.example.test", "info")
	reads := map[string]func(u config.User) error{
		"Note":         func(u config.User) error { _, err := s.Note(eng, 1, u); return err },
		"Notes":        func(u config.User) error { _, err := s.Notes(eng, NoteFilter{}, u); return err },
		"NoteCounts":   func(u config.User) error { _, err := s.NoteCounts(eng, u); return err },
		"NoteMessages": func(u config.User) error { _, _, err := s.NoteMessages(eng, 1, 10, u); return err },
		"NoteStamp":    func(u config.User) error { _, err := s.NoteStamp(eng, u); return err },
		"LeadOf":       func(u config.User) error { _, err := s.LeadOf(eng, "F-001", u); return err },
	}
	outside := config.User{Username: "zoe", Role: "pentester"}
	for name, read := range reads {
		if err := read(bDir); err != nil {
			t.Errorf("%s as the director: %v", name, err)
		}
		if err := read(outside); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s as who is not on the team: %v", name, err)
		}
	}
}

// Who may not see an engagement writes nothing on its board or in the chat of
// its findings, and is told no more than that there is no such engagement.
func TestBoardAndChatWritesAskWho(t *testing.T) {
	s, _, fd := ready(t)
	canReview(t, s, eng, "bob")
	n, err := s.CreateNote(eng, "Open port", "a.example.test", "info", "Seen.", bDir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.PostChat(eng, fd, chatMsg("Which roles?"), uBob)
	if err != nil {
		t.Fatal(err)
	}
	stamp := func() int64 {
		t.Helper()
		at, err := s.NoteStamp(eng, bDir)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	before := stamp()
	outside := config.User{Username: "zoe", Role: "reviewer"}
	left := uBob // their own message is not theirs to change any more either
	if err := s.db.RemoveMember(eng, "bob"); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"CreateNote":      func() error { _, err := s.CreateNote(eng, "Mine", "", "open", "x", outside); return err }(),
		"PostNote":        s.PostNote(eng, n.Num, "x", outside),
		"SetNoteState":    s.SetNoteState(eng, n.Num, "info", "open", outside),
		"DismissNote":     s.DismissNote(eng, n.Num, "info", "x", outside),
		"SetNoteSeverity": s.SetNoteSeverity(eng, n.Num, "low", outside),
		"EditNote":        s.EditNote(eng, n.Num, "", "Mine", "", outside),
		"MakeFinding":     func() error { _, err := s.MakeFinding(eng, n.Num, outside); return err }(),
		"SeeNote":         s.SeeNote(eng, n.Num, outside),
		"PostChat":        func() error { _, err := s.PostChat(eng, fd, chatMsg("x"), outside); return err }(),
		"HideThread":      s.HideThread(eng, fd, root.ID, false, outside),
		"EditChat":        s.EditChat(eng, fd, root.ID, "x", left),
		"DeleteChat":      s.DeleteChat(eng, fd, root.ID, left),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s by who is not on the team: %v", name, err)
		}
	}
	if got, err := s.Note(eng, n.Num, bDir); err != nil || got.Title != n.Title || got.State != "info" || got.Finding != "" || stamp() != before {
		t.Errorf("the note changed: %+v %v", got, err)
	}
	if msgs, err := s.Chat(eng, fd); err != nil || !slices.ContainsFunc(msgs, func(m chat.Message) bool { return m.ID == root.ID && m.Text == "Which roles?" }) ||
		slices.ContainsFunc(msgs, func(m chat.Message) bool { return m.User == outside.Username }) {
		t.Errorf("the chat changed: %+v %v", msgs, err)
	}
}

func TestCreateNoteChecks(t *testing.T) {
	s, _ := withEngagement(t)
	long := strings.Repeat("x", 201)
	for _, c := range []struct{ title, host, state, text, field string }{
		{"", "", "open", "x", "title"},
		{"two\nlines", "", "open", "x", "title"},
		{long, "", "open", "x", "title"},
		{"ok", "a\nb", "open", "x", "host"},
		{"ok", strings.Repeat("h", 2001), "open", "x", "host"},
		{"ok", "", "confirmed", "x", "state"},
		{"ok", "", "open", "  ", "text"},
		{"ok", "", "open", strings.Repeat("y", 10001), "text"},
		// the first message becomes a finding's description: it must fit one
		{"ok", "", "open", "## Response\nbody", "text"},
		{"ok", "", "open", "```\nunclosed", "text"},
	} {
		_, err := s.CreateNote(eng, c.title, c.host, c.state, c.text, bPen)
		if !errors.Is(err, ErrInvalidValue) || fieldOf(err) != c.field {
			t.Errorf("%q/%q/%q: %v (field %q)", c.title, c.host, c.state, err, fieldOf(err))
		}
	}
	n, err := s.CreateNote(eng, "  Verbose stack trace  ", " api.acme.test ", "", "trace", bPen)
	if err != nil || n.Num != 1 || n.Title != "Verbose stack trace" || n.Host != "api.acme.test" || n.State != "open" || n.Author != "alice" {
		t.Fatalf("created %+v %v", n, err)
	}
	if _, err := s.CreateNote("nope", "t", "", "open", "x", bPen); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown engagement: %v", err)
	}
	if _, err := s.Note(eng, 9, bDir); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown note: %v", err)
	}
}

func TestNoteStateChecks(t *testing.T) {
	s, _ := withEngagement(t)
	boardNote(t, s, "CORS null origin", "api.acme.test", "open")
	// Set state never dismisses (Dismiss asks why), knows its states and
	// refuses a move to where the note already is
	for _, to := range []string{"dismissed", "bogus", "open"} {
		if err := s.SetNoteState(eng, 1, "open", to, bRev); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("to %s: %v", to, err)
		}
	}
	if err := s.SetNoteState(eng, 1, "analyzing", "confirmed", bRev); !errors.Is(err, ErrBoardStale) {
		t.Fatalf("stale: %v", err)
	}
	if err := s.DismissNote(eng, 1, "open", "  ", bRev); fieldOf(err) != "reason" {
		t.Fatalf("no reason: %v", err)
	}
	if err := s.DismissNote(eng, 1, "open", strings.Repeat("r", 1001), bRev); fieldOf(err) != "reason" {
		t.Fatalf("long reason: %v", err)
	}
	if err := s.DismissNote(eng, 1, "open", "only on /health", bRev); err != nil {
		t.Fatal(err)
	}
	if err := s.DismissNote(eng, 1, "dismissed", "again", bRev); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("dismiss twice: %v", err)
	}
	if err := s.SetNoteState(eng, 1, "dismissed", "open", bPen); err != nil {
		t.Fatal(err)
	}
	// severities come from the configuration
	if err := s.SetNoteSeverity(eng, 1, "catastrophic", bRev); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("bad severity: %v", err)
	}
	if err := s.SetNoteSeverity(eng, 1, "low", bRev); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNoteSeverity(eng, 1, "", bRev); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Note(eng, 1, bDir); n.Severity != "" || n.State != "open" || n.DismissReason != "" {
		t.Fatalf("note %+v", n)
	}
}

// A note's ID is L-… or a bare number; a finding's F-… is not one.
func TestParseNoteID(t *testing.T) {
	for in, want := range map[string]int{"L-014": 14, "l-2": 2, "7": 7, "F-014": 0, "f-1": 0, "L-": 0, "L-0": 0, "L-1234567": 0, "x": 0} {
		if n, ok := ParseNoteID(in); n != want || ok != (want > 0) {
			t.Errorf("ParseNoteID(%q) = %d %v", in, n, ok)
		}
	}
}

func TestMakeFinding(t *testing.T) {
	s, _ := withEngagement(t)
	boardNote(t, s, "Reflected XSS in q", "https://app.acme.test/search", "open")
	if _, err := s.MakeFinding(eng, 1, bRev); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("from open: %v", err)
	}
	s.SetNoteState(eng, 1, "open", "confirmed", bRev)
	s.SetNoteSeverity(eng, 1, "high", bRev)
	ref, err := s.MakeFinding(eng, 1, bRev)
	if err != nil {
		t.Fatal(err)
	}
	ref, _ = s.Finding(eng, ref.Dir)
	m := ref.F.Meta
	if m.Title != "Reflected XSS in q" || m.Author != "bob" || m.Severity != "high" || m.Status != "draft" {
		t.Fatalf("meta %+v", m)
	}
	if len(m.Assets) != 1 || m.Assets[0].URL != "https://app.acme.test/search" {
		t.Fatalf("assets %+v", m.Assets)
	}
	sec := "Description"
	if !slices.Contains(s.Config().Sections, sec) {
		sec = s.Config().Sections[0]
	}
	if body, _ := ref.F.Section(sec); !strings.Contains(body, "Seen on **https://app.acme.test/search**.") {
		t.Fatalf("%s: %q", sec, body)
	}
	if n, _ := s.Note(eng, 1, bDir); n.Finding != m.ID {
		t.Fatalf("link %+v", n)
	}
	// read only from now on
	if err := s.PostNote(eng, 1, "late", bPen); !errors.Is(err, ErrBoardLocked) {
		t.Fatalf("post on a finding: %v", err)
	}
	if _, err := s.MakeFinding(eng, 1, bRev); !errors.Is(err, ErrBoardLocked) {
		t.Fatalf("second Make finding: %v", err)
	}
}

func TestMakeFindingFallbackSectionAndHost(t *testing.T) {
	s, _ := withEngagement(t)
	c := s.Config()
	c.Sections = []string{"Summary", "Impact"}
	s.SetConfig(c)
	boardNote(t, s, "Subdomains", "app.acme.test/search", "info")
	ref, err := s.MakeFinding(eng, 1, bPen)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := ref.F.Section("Summary"); !strings.Contains(body, "Seen on") {
		t.Fatalf("summary %q", body)
	}
	if a := ref.F.Meta.Assets; len(a) != 1 || a[0].Host != "app.acme.test/search" {
		t.Fatalf("assets %+v", a)
	}
}

// A note title with bidi controls makes a finding title without them, and
// a title already stored with one (pushed over git) is shown without it.
func TestFindingTitleBidi(t *testing.T) {
	s, dir := withEngagement(t)
	boardNote(t, s, "Upload \u202egnp.exe", "h", "info")
	ref, err := s.MakeFinding(eng, 1, bPen)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "engagements", eng, "findings", ref.Dir, "finding.md"))
	if ref.F.Meta.Title != "Upload gnp.exe" || strings.Contains(string(b), "\u202e") || strings.Contains(string(b), `\u202E`) {
		t.Fatalf("made %q:\n%s", ref.F.Meta.Title, b)
	}
	p := filepath.Join(dir, "engagements", eng, "findings", ref.Dir, "finding.md")
	os.WriteFile(p, []byte(strings.Replace(string(b), "title: Upload gnp.exe", "title: \"Upload \u202egnp.exe\"", 1)), 0o644)
	got, err := s.Finding(eng, ref.Dir)
	if err != nil || got.F.Meta.Title != "Upload gnp.exe" {
		t.Fatalf("stored override shown: %q %v", got.F.Meta.Title, err)
	}
}

// The finding takes the note as it is once claimed: a severity set just
// before the claim counts.
func TestMakeFindingReadsAfterClaim(t *testing.T) {
	s, _ := withEngagement(t)
	boardNote(t, s, "x", "h", "info")
	d := s.DB()
	// someone sets the severity between the first read and the claim
	s.beforeClaim = func() { d.SetNoteSeverity(eng, 1, "bob", "medium") }
	ref, err := s.MakeFinding(eng, 1, bRev)
	if err != nil {
		t.Fatal(err)
	}
	if ref.F.Meta.Severity != "medium" {
		t.Fatalf("severity %q", ref.F.Meta.Severity)
	}
}

func TestMakeFindingOnce(t *testing.T) {
	s, _ := withEngagement(t)
	boardNote(t, s, "S3 listing", "bucket", "open")
	s.SetNoteState(eng, 1, "open", "confirmed", bRev)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) { defer wg.Done(); _, errs[i] = s.MakeFinding(eng, 1, bRev) }(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	refs, _ := s.ListFindings(eng)
	if ok != 1 || len(refs) != 1 {
		t.Fatalf("%d made, %d findings: %v", ok, len(refs), errs)
	}
}

func TestBoardArchivedStore(t *testing.T) {
	s, _ := withEngagement(t)
	boardNote(t, s, "x", "h", "info")
	boardNote(t, s, "y", "h", "open")
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	_, cerr := s.CreateNote(eng, "t", "", "open", "x", bPen)
	_, merr := s.MakeFinding(eng, 1, bPen)
	_, oerr := s.MakeFinding(eng, 2, bPen)
	for name, err := range map[string]error{
		"create": cerr, "make": merr, "make of an open one": oerr,
		"post":  s.PostNote(eng, 1, "x", bPen),
		"state": s.SetNoteState(eng, 1, "info", "open", bPen),
	} {
		if !errors.Is(err, ErrArchived) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n, _ := s.Note(eng, 1, bDir); n.Pending || n.Finding != "" {
		t.Fatalf("archived note claimed %+v", n)
	}
}

// Every board write tells the subscribers once that the engagement's board
// changed, after it committed; a refused write and reading a lead tell
// nothing.
func TestBoardWritesNotify(t *testing.T) {
	s, _ := withEngagement(t)
	told := 0
	s.OnChange(func(c Change) {
		if c.Kind != ChangeBoard {
			return
		}
		if c != (Change{Eng: eng, Kind: ChangeBoard}) {
			t.Errorf("told %+v", c)
		}
		told++
	})
	note := func(num int) Note {
		t.Helper()
		n, err := s.Note(eng, num, bDir)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, w := range []struct {
		what string
		do   func() error
		want int
	}{
		{"create", func() error { boardNote(t, s, "S3 listing", "bucket", "open"); return nil }, 1},
		{"post", func() error { return s.PostNote(eng, 1, "cc @bob", bPen) }, 1},
		{"state", func() error { return s.SetNoteState(eng, 1, "open", "analyzing", bRev) }, 1},
		{"severity", func() error { return s.SetNoteSeverity(eng, 1, "high", bRev) }, 1},
		{"edit", func() error { return s.EditNote(eng, 1, NoteBase(note(1)), "S3 bucket listing", "bucket", bRev) }, 1},
		{"dismiss", func() error { return s.DismissNote(eng, 1, "analyzing", "public on purpose", bRev) }, 1},
		{"see", func() error { return s.SeeNote(eng, 1, bRev) }, 0},
		{"back to confirmed", func() error { return s.SetNoteState(eng, 1, "dismissed", "confirmed", bRev) }, 1},
		{"make finding", func() error { _, err := s.MakeFinding(eng, 1, bRev); return err }, 1},
	} {
		told = 0
		if err := w.do(); err != nil || told != w.want {
			t.Errorf("%s: %v, told %d times, want %d", w.what, err, told, w.want)
		}
	}

	// refused: a state that moved on, a missing title, a lead that is a finding
	boardNote(t, s, "CORS", "", "open")
	told = 0
	_, cerr := s.CreateNote(eng, "", "", "open", "x", bPen)
	_, merr := s.MakeFinding(eng, 2, bPen)
	for what, err := range map[string]error{
		"create": cerr, "make": merr,
		"state":    s.SetNoteState(eng, 2, "analyzing", "confirmed", bRev),
		"dismiss":  s.DismissNote(eng, 2, "analyzing", "x", bRev),
		"post":     s.PostNote(eng, 1, "late", bPen),
		"severity": s.SetNoteSeverity(eng, 1, "low", bPen),
		"edit":     s.EditNote(eng, 2, "stale", "t", "", bPen),
	} {
		if err == nil {
			t.Errorf("%s was not refused", what)
		}
	}
	if told != 0 {
		t.Errorf("refused writes told %d times", told)
	}
}

// The finding is made and only its link to the lead fails: the lead stays
// claimed, so the open boards are told all the same.
func TestMakeFindingNotifiesWithoutLink(t *testing.T) {
	s, _ := withEngagement(t)
	boardNote(t, s, "x", "h", "info")
	s.OnEvent(func(e Event) {
		if e.Kind == EventCreated {
			if _, err := s.DB().Exec("UPDATE board_notes SET finding = 'elsewhere' WHERE eng = ? AND num = 1", eng); err != nil {
				t.Error(err)
			}
		}
	})
	told := 0
	s.OnChange(func(c Change) {
		if c.Kind == ChangeBoard {
			told++
		}
	})
	if _, err := s.MakeFinding(eng, 1, bRev); err == nil || told != 1 {
		t.Fatalf("%v, told %d times", err, told)
	}
}

func TestUnseenVisible(t *testing.T) {
	s, _ := withEngagement(t)
	s.DB().AddMembers(eng, "alice", "bob")
	boardNote(t, s, "x", "h", "open")
	if u, n, _ := s.UnseenQueue(bRev, []string{eng}, 50); len(u) != 1 || n != 1 {
		t.Fatalf("bob %+v", u)
	}
	// off the team: nothing of that engagement
	if err := s.RemoveMember(eng, "bob", bDir); err != nil {
		t.Fatal(err)
	}
	s.SeeNote(eng, 1, bRev) // a stale tab still reads it
	s.PostNote(eng, 1, "more", bPen)
	if u, n, _ := s.UnseenQueue(bRev, []string{eng}, 50); len(u) != 0 || n != 0 {
		t.Fatalf("removed member sees %+v", u)
	}
}
