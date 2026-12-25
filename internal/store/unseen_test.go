package store

import (
	"testing"

	"github.com/abno525/yars/internal/logs"
)

// A change that is made while its line of the audit log cannot be written
// says so in the service log.
func TestLostAuditLineIsLogged(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, todoRule)
	if err := s.UpdateSection(eng, fd, "Impact", "a TODO here", "", alice); err != nil {
		t.Fatal(err)
	}
	checked(t, s, fd)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	breakAudit(t, s)
	if err := s.DismissWhy(eng, fd, "todo", "section:Impact", "TODO", "fine here", uBob); err != nil {
		t.Fatal(err)
	}
	recs := out.With("a change is not in the audit log")
	if len(recs) != 1 || recs[0].Str("action") != "check.dismiss" || recs[0].Str("user") != "bob" {
		t.Fatalf("log:\n%s", out.Text())
	}
}

// A run whose end cannot be stored says so in the service log.
func TestLostRunEndIsLogged(t *testing.T) {
	s, _, fd := ready(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	fid := load(t, s, fd).F.Meta.ID
	s.db.Close()
	s.failRun(1, eng, fid, "interrupted")
	recs := out.With("the end of a check run is not stored")
	if len(recs) != 1 || recs[0].Str("eng") != eng || recs[0].Str("finding") != fid {
		t.Fatalf("log:\n%s", out.Text())
	}
}
