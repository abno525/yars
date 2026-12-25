package store

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/logs"
)

// noAudit makes the audit log take no line.
func noAudit(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.db.Exec("CREATE TRIGGER noaudit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
}

// A change of the team, a role on it, and archiving or reopening an engagement
// stand only with their line in the audit log: without it nothing is changed,
// committed or told.
func TestTeamChangeNeedsItsAuditLine(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	canReview(t, s, eng, uBob.Username, uCarol.Username)
	if err := s.db.RemoveMember(eng, uCarol.Username); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		t.Helper()
		team, err := s.db.Members(eng)
		if err != nil {
			t.Fatal(err)
		}
		roles, err := s.db.TeamRoles(eng)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(team, roles, s.Archived(eng), git(t, ed, "rev-parse", "HEAD"))
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	try := func(name string, change func() error) {
		t.Helper()
		was, told := state(), len(rec.kinds())
		if err := change(); err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Errorf("%s: %v", name, err)
		}
		if now := state(); now != was {
			t.Errorf("%s went through without its line: %s, was %s", name, now, was)
		}
		if n := len(rec.kinds()); n != told {
			t.Errorf("%s was told: %v", name, rec.kinds())
		}
	}
	noAudit(t, s)
	try("add", func() error { return s.AddMembers(eng, []string{uCarol.Username}, uDora) })
	try("remove", func() error { return s.RemoveMember(eng, uBob.Username, uDora) })
	try("role", func() error { return s.SetMemberRole(eng, uBob.Username, MemberLead, uDora) })
	try("archive", func() error { return s.Archive(eng, uDora) })
	if _, err := s.db.Exec("DROP TRIGGER noaudit"); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	noAudit(t, s)
	try("reopen", func() error { return s.Unarchive(eng, uDora) })
}

// An archive whose file is not committed is taken back, and the audit log says
// both: the engagement was closed for that moment.
func TestArchiveTakenBackIsAudited(t *testing.T) {
	s, dir, _ := newFinding(t)
	undo := lockIndex(t, filepath.Join(dir, "engagements", eng))
	err := s.Archive(eng, uDora)
	undo()
	if err == nil || s.Archived(eng) {
		t.Fatalf("archived though git cannot commit: %v", err)
	}
	if got := archiveRows(t, s); !slices.Equal(got, []string{"dora eng.unarchive", "dora eng.archive"}) {
		t.Fatalf("audit %v", got)
	}
	if l, err := s.DB().AuditLog(1); err != nil || len(l) != 1 || l[0].Detail != "workflow.yaml not committed" {
		t.Fatalf("audit %+v %v", l, err)
	}
}

// The AI switch is a commit, which no lost line takes back: the change is
// answered as made, and the service log says that the line is missing.
func TestAISwitchLosesItsAuditLine(t *testing.T) {
	s, _, _ := newFinding(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	noAudit(t, s)
	if err := s.SetEngagementAI(eng, false, uDora); err != nil {
		t.Fatalf("told as failed: %v", err)
	}
	if e, err := s.Engagement(eng); err != nil || !e.AIOff() {
		t.Fatalf("the switch: %+v %v", e, err)
	}
	if !strings.Contains(out.Text(), "disk full") || !strings.Contains(out.Text(), slog.LevelError.String()) {
		t.Fatalf("log:\n%s", out.Text())
	}
}
