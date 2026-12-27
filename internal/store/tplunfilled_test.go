package store

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// A placeholder nobody filled holds Submit and Approve, and in the simple
// workflow Complete, until its text is written; a finding without a template
// may say {{host}}.
func TestUnfilledHoldsSubmit(t *testing.T) {
	s, _ := withEngagement(t)
	canReview(t, s, eng, "bob")
	asked(t, s)
	ref := fromTpl(t, s, "asked")
	want := []string{"{{host}} in Description", "{{url}} in Description", "{{url}} in Location", "{{host}} in the reason for Attack Complexity"}
	if got := ref.F.Meta.Unfilled; !slices.Equal(got, want) {
		t.Fatalf("unfilled %q", got)
	}
	if err := s.SetReviewers(eng, ref.Dir, []string{"bob"}, uAlice); err != nil {
		t.Fatal(err)
	}
	const all = "cannot submit for verification: fill {{host}} in Description; fill {{url}} in Description; fill {{url}} in Location; fill {{host}} in the reason for Attack Complexity"
	if err := s.Transition(eng, ref.Dir, workflow.Submit, "", uAlice); !denied(err) || !strings.EqualFold(err.Error(), all) {
		t.Fatalf("submit: %v", err)
	}
	if err := s.UpdateSection(eng, ref.Dir, "Description", "On api, {{ host }}.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateDetails(eng, ref.Dir, map[string]string{"Location": "/x"}, "", alice); err != nil {
		t.Fatal(err)
	}
	if got := load(t, s, ref.Dir).F.Meta.Unfilled; !slices.Equal(got, want[3:]) {
		t.Fatalf("left %q", got)
	}
	if _, err := s.UpdateCVSSRows(eng, ref.Dir, CVSSChange{Reasons: map[string]string{"AC": "only on api"}}, alice); err != nil {
		t.Fatal(err)
	}
	for _, step := range []func() error{
		func() error { return s.Transition(eng, ref.Dir, workflow.Submit, "", uAlice) },
		func() error { return s.UpdateSection(eng, ref.Dir, "Impact", "Of {{client}}.", "", uBob) },
		func() error { return s.Transition(eng, ref.Dir, workflow.Clear, "", uBob) }, // a sign-off is not held
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Transition(eng, ref.Dir, workflow.Approve, "", uDora); !denied(err) || !strings.HasSuffix(err.Error(), ": fill {{client}} in Impact") {
		t.Fatalf("approve: %v", err)
	}

	own, _, fd := ready(t)
	if err := own.UpdateSection(eng, fd, "Impact", "The template engine prints {{host}}.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := own.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatalf("not made from a template: %v", err)
	}
}

func TestUnfilledHoldsComplete(t *testing.T) {
	s, _ := newSimpleStore(t)
	newTemplate(t, s, "one", "One")
	setTplSection(t, s, "one", "Impact", "On {{url}}.")
	made, err := s.CreateFindingFrom(eng, "One", "one", sAnna.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateCVSSRows(eng, made.Dir, CVSSChange{Reasons: map[string]string{"AC": "a race", "UI": "a click"}}, sAnna); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, made.Dir, workflow.Complete, "", sBen); !denied(err) || err.Error() != "cannot complete: fill {{url}} in Impact" {
		t.Fatalf("complete: %v", err)
	}
	if err := s.UpdateSection(eng, made.Dir, "Impact", "On /x.", "", sAnna); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, made.Dir, workflow.Complete, "", sBen); err != nil {
		t.Fatal(err)
	}
}

// A merge copies the sections, and in a target without a template nothing would
// hold their placeholders: it is refused until they are filled. The details
// rows and the CVSS reasons do not move, so theirs do not count.
func TestUnfilledHoldsMerge(t *testing.T) {
	s, dir := withEngagement(t)
	dst, err := s.CreateFinding(eng, "Target", alice)
	if err != nil {
		t.Fatal(err)
	}
	asked(t, s)
	src := fromTpl(t, s, "asked").Dir
	const all = "cannot merge F-002: fill {{host}} in Description; fill {{url}} in Description"
	was := bodyOf(load(t, s, dst.Dir).F, "Description")
	refused := func(want string, err error) {
		t.Helper()
		if !denied(err) || err.Error() != want {
			t.Errorf("merge: %v", err)
		}
		if m := load(t, s, src).F.Meta; m.Status != "draft" || m.Withdrawn != nil || bodyOf(load(t, s, dst.Dir).F, "Description") != was {
			t.Errorf("a refused merge changed something: %+v", m)
		}
	}
	refused(all, s.Merge(eng, src, dst.Dir, uDora))
	if err := s.UpdateSection(eng, src, "Description", "On api.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSection(eng, src, "Impact", "Of ACME.", "", alice); err != nil {
		t.Fatal(err)
	}
	// one that comes back between the first look and the commit
	filled := rawFile(t, dir, src)
	fp := filepath.Join(dir, "engagements", eng, "findings", src, "finding.md")
	end := waitingMerge(t, s, src, dst.Dir)
	if err := os.WriteFile(fp, bytes.Replace(filled, []byte("Of ACME."), []byte("Of {{client}}."), 1), 0o644); err != nil {
		t.Error(err)
	}
	refused("cannot merge F-002: fill {{client}} in Impact", end())
	if err := os.WriteFile(fp, filled, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Merge(eng, src, dst.Dir, uDora); err != nil {
		t.Fatal(err)
	}
	if got := bodyOf(load(t, s, dst.Dir).F, "Impact"); !strings.Contains(got, "Of ACME.") {
		t.Errorf("not merged: %q", got)
	}
}

func TestSimpleUnfilledHoldsMerge(t *testing.T) {
	s, _ := newSimpleStore(t)
	dst, err := s.CreateFinding(eng, "Target", sAnna.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	newTemplate(t, s, "one", "One")
	setTplSection(t, s, "one", "Impact", "On {{url}}.")
	src, err := s.CreateFindingFrom(eng, "One", "one", sAnna.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Merge(eng, src.Dir, dst.Dir, sBen); !denied(err) || err.Error() != "cannot merge F-002: fill {{url}} in Impact" {
		t.Fatalf("merge: %v", err)
	}
}

// A details row that the configuration does not name holds the finding too: its
// page shows it under Other. A push changes such a row.
func TestUnfilledForeignRow(t *testing.T) {
	s, _ := withEngagement(t)
	canReview(t, s, eng, "bob")
	newTemplate(t, s, "param", "Parameter")
	if err := s.SaveTemplate("param", alice, func(f *finding.Finding) (*finding.Finding, error) {
		return f, f.SetMeta("details", map[string]string{"Parameter": "on {{host}}"})
	}); err != nil {
		t.Fatal(err)
	}
	ref := fromTpl(t, s, "param")
	if err := s.SetReviewers(eng, ref.Dir, []string{"bob"}, uAlice); err != nil {
		t.Fatal(err)
	}
	const held = "fill {{host}} in a details row"
	if err := s.Transition(eng, ref.Dir, workflow.Submit, "", uAlice); !denied(err) || !strings.Contains(err.Error(), held) || strings.Contains(err.Error(), "Parameter") {
		t.Fatalf("submit: %v", err)
	}
	if err := s.UpdateDetails(eng, ref.Dir, map[string]string{"Parameter": "on api"}, "", alice); err != nil {
		t.Fatal(err)
	}
	if got := load(t, s, ref.Dir).F.Meta.Unfilled; len(got) != 0 {
		t.Fatalf("left %q", got)
	}
}

// Only places the configuration knows are named. The reason of a metric the
// vector does not have is on no page and in no report, so it does not count.
func TestUnfilledPlaces(t *testing.T) {
	s, _ := withEngagement(t)
	f := finding.New("F-001", "x", "alice", nil)
	f.SetSection("Secret name", "{{host}} {{host}}")
	f.SetSection("Other name", "{{host}} {{url}}")
	f.SetSection("Impact", "{{title}}")
	for k, v := range map[string]any{
		"details":      map[string]string{"Secret row": "{{url}} {{host}}", "Any row": "{{host}}", "Cause": "{{host}}", "Location": "{{host}}"},
		"cvss":         "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
		"cvss_reasons": map[string]string{"XX": "{{host}}", "AV": "{{client}}"},
	} {
		if err := f.SetMeta(k, v); err != nil {
			t.Fatal(err)
		}
	}
	for tpl, want := range map[any][]string{
		"hsts": {"{{host}} in a section", "{{url}} in a section", "{{title}} in Impact", "{{host}} in Location", "{{host}} in Cause", "{{host}} in a details row", "{{url}} in a details row", "{{client}} in the reason for Attack Vector"},
		"a b":  nil,
		7:      nil,
	} {
		if err := f.SetMeta(TemplateKey, tpl); err != nil {
			t.Fatal(err)
		}
		if got := unfilled(f, s.Config()); !slices.Equal(got, want) {
			t.Errorf("template %v: %q", tpl, got)
		}
	}
	f.Meta.Unfilled = []string{"x"}
	if err := f.SetMeta("severity", "low"); err != nil || len(f.Meta.Unfilled) != 1 {
		t.Errorf("SetMeta dropped it: %v", err)
	}
}
