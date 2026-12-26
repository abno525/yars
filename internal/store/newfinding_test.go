package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// A finding made with its texts is one commit, and tells of itself as it is.
func TestCreateFindingWith(t *testing.T) {
	s, dir := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uBob, uDora}, "alice", "bob")
	rec := &recorder{}
	s.OnEvent(rec.add)
	vector := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	before := git(t, dir+"/engagements/"+eng, "rev-list", "--count", "HEAD")
	ref, err := s.CreateFindingWith(eng, NewFinding{Title: " Open bucket ", Finders: []string{"bob"}, Reviewers: []string{"bob", " "},
		Parts: []Part{CVSSChange{Vector: &vector}, DetailsEdit{Values: map[string]string{"Cause": "x "}},
			AssetsEdit{Rows: []finding.Asset{{Host: "a"}}}, ReferencesEdit{Rows: []string{"cwe 89"}}, SectionEdit{Name: "Impact", Body: "All of it."}}}, uAlice)
	if err != nil {
		t.Fatal(err)
	}
	if last(t, dir, "%s") != "F-001: create" || git(t, dir+"/engagements/"+eng, "rev-list", "--count", "HEAD^") != before {
		t.Errorf("the last commit is %q", last(t, dir, "%s"))
	}
	m := load(t, s, ref.Dir).F.Meta
	if m.Title != "Open bucket" || m.Severity != "critical" || m.Details["Cause"] != "x" || len(m.Assets) != 1 || !slices.Equal(m.References.Items(), []string{"CWE-89"}) || !slices.Equal(m.Reviewers, []string{"bob"}) || !slices.Equal(m.FoundBy, []string{"bob"}) {
		t.Errorf("%+v", m)
	}
	if e := rec.last(EventCreated); e.Severity != "critical" || e.Title != "Open bucket" {
		t.Errorf("created: %+v", e)
	}
	if e := rec.last(EventReviewers); !slices.Equal(e.Added, []string{"bob"}) || e.Fid != "F-001" {
		t.Errorf("reviewers: %+v", e)
	}
	if got := rec.count(EventCreated) + rec.count(EventReviewers); got != 2 || len(rec.kinds()) != 2 {
		t.Errorf("events %v", rec.kinds())
	}
}

// Nothing is made when a part or a reviewer is refused, and no number is spent.
func TestCreateFindingWithRefused(t *testing.T) {
	s, dir := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uBob, uCarol, {Username: "off", Role: "pentester"}}, "alice", "bob")
	head := last(t, dir, "%H")
	for what, n := range map[string]NewFinding{
		"a severity":              {Parts: []Part{SeverityEdit{Severity: "urgent"}}},
		"a second part":           {Parts: []Part{SeverityEdit{Severity: "low"}, ReferencesEdit{Rows: []string{"x"}}}},
		"a section":               {Parts: []Part{SectionEdit{Name: "Impact", Body: "## x"}}},
		"a reviewer off the team": {Reviewers: []string{"bob", "carol"}},
		"the author as reviewer":  {Reviewers: []string{"alice"}},
	} {
		n.Title = "x"
		if ref, err := s.CreateFindingWith(eng, n, uAlice); err == nil || ref.F != nil {
			t.Errorf("%s: %v %v", what, ref.Dir, err)
		}
	}
	var sec *SectionError
	if _, err := s.CreateFindingWith(eng, NewFinding{Title: "x", Parts: []Part{SectionEdit{Name: "Impact", Body: "## x"}}}, uAlice); !errors.As(err, &sec) || sec.Name != "Impact" {
		t.Errorf("the refused section: %v", err)
	}
	if _, err := s.CreateFindingWith(eng, NewFinding{Title: "x", Reviewers: []string{"zed"}}, config.User{Username: "off", Role: "pentester"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("off the team: %v", err)
	}
	if last(t, dir, "%H") != head {
		t.Error("a refusal made a commit")
	}
	if ref, err := s.CreateFinding(eng, "next", alice); err != nil || ref.F.Meta.ID != "F-001" {
		t.Errorf("the next one is %v %v", ref.Dir, err)
	}
}

// A reviewer who is disabled just after the commit: the finding stands, and the
// caller hears both.
func TestCreateFindingWithReviewerGone(t *testing.T) {
	s, _ := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uBob}, "alice", "bob")
	s.OnEvent(func(e Event) {
		if e.Kind == EventCreated {
			if err := s.db.SetDisabled("bob", true); err != nil {
				t.Error(err)
			}
		}
	})
	ref, err := s.CreateFindingWith(eng, NewFinding{Title: "x", Reviewers: []string{"bob"}}, uAlice)
	if !errors.Is(err, ErrInvalidValue) || ref.F == nil || ref.F.Meta.ID != "F-001" {
		t.Fatalf("%v %v", ref.Dir, err)
	}
	if m := load(t, s, ref.Dir).F.Meta; len(m.Reviewers) != 0 {
		t.Errorf("reviewers %v", m.Reviewers)
	}
}

// SeverityEdit is the severity of a finding with a vector, over its rating with
// a reason, and of one without.
func TestSeverityEdit(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS") // has a vector, rated low
	for what, c := range map[string]struct {
		slug        string
		e           SeverityEdit
		sev, reason string
		refused     bool
	}{
		"no vector":               {"", SeverityEdit{Severity: "high"}, "high", "", false},
		"no vector but a reason":  {"", SeverityEdit{Severity: "high", Reason: "x"}, "", "", true},
		"over the rating":         {"hsts", SeverityEdit{Severity: "high", Reason: "x"}, "high", "x", false},
		"over it without a word":  {"hsts", SeverityEdit{Severity: "high"}, "", "", true},
		"the rating":              {"hsts", SeverityEdit{Severity: "low"}, "low", "", false},
		"none":                    {"", SeverityEdit{}, "", "", true},
		"one that is no severity": {"hsts", SeverityEdit{Severity: "urgent", Reason: "x"}, "", "", true},
	} {
		ref, err := s.CreateFindingWith(eng, NewFinding{Title: "x", Template: c.slug, Parts: []Part{c.e}}, uAlice)
		if c.refused {
			if !errors.Is(err, ErrInvalidValue) {
				t.Errorf("%s: %v", what, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", what, err)
		} else if m := load(t, s, ref.Dir).F.Meta; m.Severity != c.sev || m.SeverityReason != c.reason {
			t.Errorf("%s: %s %q", what, m.Severity, m.SeverityReason)
		}
	}
}
