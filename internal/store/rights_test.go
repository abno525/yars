package store

import (
	"errors"
	"image/color"
	"reflect"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// The store itself asks who may change a settings file: rules and the
// configuration are an admin's, destinations and brands a director's by the
// account (a lead's role ends with the engagement), templates everybody's.
func TestSettingsAskTheirRight(t *testing.T) {
	s, _ := withEngagement(t)
	pen, admin := config.User{Username: "pen", Role: "pentester"}, config.User{Username: "ann", Role: "pentester", IsAdmin: true}
	director := config.User{Username: "dan", Role: "director"}
	lead := config.User{Username: "lena", Role: "pentester", EngRole: "director"}
	for _, c := range []struct {
		path string
		may  []config.User
		not  []config.User
	}{
		{".yars/rules/r.yaml", []config.User{admin}, []config.User{pen, lead, director}},
		{".yars/config.yaml", []config.User{admin}, []config.User{pen, lead, director}},
		{".yars/exporters/x.yaml", []config.User{director}, []config.User{pen, lead, admin}},
		{".yars/brands/b.yaml", []config.User{director}, []config.User{pen, lead, admin}},
		{".yars/templates/t.md", []config.User{pen, lead, director, admin}, nil},
	} {
		save := func(u config.User) error {
			return s.EditSettings("save", u, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
				return []SettingsFile{{Path: c.path, Data: []byte("# by " + u.Username + "\n")}}, nil
			}, nil)
		}
		for _, u := range c.not {
			if err := save(u); !denied(err) {
				t.Errorf("%s by %s: %v", c.path, u.Username, err)
			}
		}
		for _, u := range c.may {
			if err := save(u); err != nil {
				t.Errorf("%s by %s: %v", c.path, u.Username, err)
			}
		}
	}
}

// Nor do they change a finding, take part in its chat, move it on, run its
// checks or write on the team board.
func TestOutsiderChangesNothing(t *testing.T) {
	s, dir, fd := ready(t)
	msg, err := s.PostChat(eng, fd, chatMsg("hi"), uAlice)
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.CreateNote(eng, "Lead", "", "open", "text", uAlice)
	if err != nil {
		t.Fatal(err)
	}
	eve := config.User{Username: "eve", Role: "reviewer"}
	head, before := last(t, dir, "%H"), stateOf(t, s, fd)
	_, attach := s.AddAttachment(eng, fd, "a.png", pngBytes(t, color.White), eve)
	_, post := s.PostChat(eng, fd, chatMsg("me too"), eve)
	_, note := s.CreateNote(eng, "Mine", "", "open", "text", eve)
	_, finding := s.MakeFinding(eng, n.Num, eve)
	_, check := s.StartCheck(eng, fd, eve)
	for name, err := range map[string]error{
		"a section":           s.UpdateSection(eng, fd, "Impact", "x", "", eve),
		"the severity":        s.UpdateSeverity(eng, fd, "low", "", eve),
		"evidence":            attach,
		"a retest result":     s.SetRetestResult(eng, fd, "fixed", eve),
		"the finders":         s.SetFinders(eng, fd, "", []string{"eve"}, eve),
		"another author":      s.HandOver(eng, fd, "bob", "", false, eve),
		"the reviewers":       s.SetReviewers(eng, fd, []string{"carol"}, eve),
		"one more reviewer":   s.AddReviewers(eng, fd, []string{"carol"}, eve),
		"Submit":              s.Transition(eng, fd, workflow.Submit, "", eve),
		"reported":            s.MarkExported(eng, fd, "jira", "", "", eve),
		"a message":           post,
		"another's message":   s.DeleteChat(eng, fd, msg.ID, eve),
		"a shown thread":      s.HideThread(eng, fd, msg.ID, false, eve),
		"a check":             check,
		"a cancel":            s.CancelRun(eng, fd, eve),
		"a fix":               s.StartFix(eng, fd, eve),
		"a dismissal":         s.DismissWhy(eng, fd, "r", "", "q", "why", eve),
		"a dismissal undone":  s.Undismiss(eng, fd, "r", "", "q", eve),
		"a template version":  s.DismissTemplate(eng, fd, "abc", eve),
		"a lead":              note,
		"a lead's message":    s.PostNote(eng, n.Num, "x", eve),
		"a lead's state":      s.SetNoteState(eng, n.Num, "open", "confirmed", eve),
		"a lead dismissed":    s.DismissNote(eng, n.Num, "open", "no", eve),
		"a lead's severity":   s.SetNoteSeverity(eng, n.Num, "low", eve),
		"a lead's title":      s.EditNote(eng, n.Num, "", "Other", "", eve),
		"a finding of a lead": finding,
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if now := last(t, dir, "%H"); now != head {
		t.Errorf("committed: %s", last(t, dir, "%an|%s"))
	}
	if now := stateOf(t, s, fd); !reflect.DeepEqual(now, before) {
		t.Errorf("state %+v, was %+v", now, before)
	}
}

// Who is not on the team makes no finding and writes no report text, whatever
// asked the store for it. For them there is no such engagement.
func TestOutsiderMakesNothing(t *testing.T) {
	s, dir, _ := newFinding(t)
	if err := s.SaveTemplate("sqli", alice, func(*finding.Finding) (*finding.Finding, error) { return s.NewTemplate("SQLi"), nil }); err != nil {
		t.Fatal(err)
	}
	eve := config.User{Username: "eve", Role: "reviewer"}
	head := last(t, dir, "%H")
	_, blank := s.CreateFindingFound(eng, "Mine", "", TemplateFill{}, nil, eve)
	_, filled := s.CreateFindingFound(eng, "Mine", "sqli", TemplateFill{}, nil, eve)
	_, picture := s.AddReportAttachment(eng, "a.png", pngBytes(t, color.White), eve)
	for name, err := range map[string]error{
		"a blank finding":         blank,
		"a finding of a template": filled,
		"a report section":        s.UpdateReportSection(eng, "Scope", "x", "", eve),
		"a picture":               picture,
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if now := last(t, dir, "%H"); now != head {
		t.Errorf("committed: %s", last(t, dir, "%an|%s"))
	}
	if err := s.db.AddMembers(eng, "eve"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateReportSection(eng, "Scope", "x", "", eve); err != nil {
		t.Errorf("on the team: %v", err)
	}
	if _, err := s.CreateFindingFound(eng, "Mine", "", TemplateFill{}, nil, eve); err != nil {
		t.Errorf("on the team: %v", err)
	}
}
