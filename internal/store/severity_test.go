package store

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// The vectors of the severity tests, named by their score: 9.8 and 9.1 are
// critical, 8.1 is high.
const (
	vec98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	vec91 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	vec81 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
)

// A severity that is not the vector's rating counts only with a reason;
// without a valid vector the stored severity is the severity.
func TestSeverityOf(t *testing.T) {
	for _, c := range []struct {
		sev, cvss, reason string
		want              string
		over              bool
	}{
		{"medium", vec98, "lab host", "medium", true},
		{"medium", vec98, "", "critical", false},
		{"medium", vec98, "  \r\n ", "critical", false},
		{"critical", vec98, "lab host", "critical", false},
		{"", vec98, "lab host", "critical", false},
		{"medium", "", "lab host", "medium", false},
		{"medium", "8.1", "lab host", "medium", false},
	} {
		m := finding.Meta{Severity: c.sev, CVSS: c.cvss, SeverityReason: c.reason}
		if got := SeverityOf(m); got != c.want {
			t.Errorf("%+v: severity %q, want %q", c, got, c.want)
		}
		rating, over := Override(m)
		wantRating := ""
		if c.cvss == vec98 {
			wantRating = "critical"
		}
		if over != c.over || rating != wantRating {
			t.Errorf("%+v: rating %q, override %v", c, rating, over)
		}
	}
	if got := CleanSeverityReason(" \r\none\r\ntwo \r\n"); got != "one\ntwo" {
		t.Errorf("cleaned reason %q", got)
	}
}

// notRating is a severity that is not the rating of vector.
func notRating(vector string) string {
	if cvss.Derive(vector, "") == "low" {
		return "medium"
	}
	return "low"
}

// A severity beside a CVSS 4.0 vector that is not its rating and has no
// reason is from before YARS read 4.0: it is the severity until a CVSS row is
// saved, which writes the rating.
func TestKeptSeverity(t *testing.T) {
	rating, other := cvss.Derive(vec40a, ""), notRating(vec40a)
	for _, c := range []struct {
		name string
		m    finding.Meta
		want string
		kept bool
	}{
		{"another severity", finding.Meta{Severity: other, CVSS: vec40a}, other, true},
		{"the rating", finding.Meta{Severity: rating, CVSS: vec40a}, rating, false},
		{"none", finding.Meta{CVSS: vec40a}, rating, false},
		{"an override", finding.Meta{Severity: other, CVSS: vec40a, SeverityReason: "lab host"}, other, false},
		{"a vector that is not complete", finding.Meta{Severity: other, CVSS: "CVSS:4.0/AV:N"}, other, false},
		{"a 3.1 vector", finding.Meta{Severity: "low", CVSS: vec98}, "critical", false},
	} {
		if got, kept := SeverityOf(c.m), Kept(c.m); got != c.want || kept != c.kept {
			t.Errorf("%s: %q, kept %v; want %q, %v", c.name, got, kept, c.want, c.kept)
		}
	}

	s, dir, fd := newFinding(t)
	for _, c := range []struct {
		name string
		ch   CVSSChange
	}{
		{"a reason", CVSSChange{Reasons: map[string]string{"AC": "no race"}}},
		{"the rating", CVSSChange{Severity: &rating}},
	} {
		older(t, s, dir, fd, vec40a, other)
		if err := s.UpdateSection(eng, fd, "Impact", c.name, "", alice); err != nil {
			t.Fatal(err)
		}
		wantSeverity(t, s, fd, other, "")
		if err := s.UpdateSeverity(eng, fd, "info", "", alice); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("a severity alone: %v", err)
		}
		if _, err := s.UpdateCVSSRows(eng, fd, c.ch, alice); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		wantSeverity(t, s, fd, rating, "")
	}
	// a retest takes it along as it is
	older(t, s, dir, fd, vec40a, other)
	whileComplete(t, s, eng, "F-001", func() {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
	if ref, err := s.Finding("rt", fd); err != nil || !Kept(ref.F.Meta) || SeverityOf(ref.F.Meta) != other {
		t.Fatalf("the copy: %+v %v", ref.F.Meta, err)
	}
}

// older gives the finding vector and sev as a file from before YARS read
// the vector's version has them.
func older(t *testing.T, s *Store, dir, fd, vector, sev string) {
	t.Helper()
	f := load(t, s, fd).F
	if err := errors.Join(f.SetMeta("cvss", vector), f.SetMeta("severity", sev), f.SetMeta("severity_reason", nil)); err != nil {
		t.Fatal(err)
	}
	pushed(t, dir, fd, raw(t, dir, eng, fd), string(f.Bytes()))
}

// A template from before has the severity its page shows, the rating, in the
// finding made from it.
func TestTemplateOldSeverity(t *testing.T) {
	s, _ := withEngagement(t)
	err := s.SaveTemplate("hsts", alice, func(*finding.Finding) (*finding.Finding, error) {
		f := s.NewTemplate("HSTS")
		return f, errors.Join(f.SetMeta("severity", notRating(vec40a)), f.SetMeta("cvss", vec40a))
	})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.CreateFindingFrom(eng, "HSTS on api", "hsts", alice)
	if err != nil {
		t.Fatal(err)
	}
	if v := load(t, s, ref.Dir).F.Meta.CVSS; v != vec40a {
		t.Fatalf("the vector is %s", v)
	}
	wantSeverity(t, s, ref.Dir, cvss.Derive(vec40a, ""), "")
}

func ptr(s string) *string { return &s }

// override gives the finding the vector 9.8, then sets medium over it.
func override(t *testing.T, s *Store, fd string) {
	t.Helper()
	if err := s.UpdateCVSS(eng, fd, vec98, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Severity: ptr("medium"), SeverityReason: "lab host"}, alice); err != nil {
		t.Fatal(err)
	}
	wantSeverity(t, s, fd, "medium", "lab host")
}

// wantSeverity checks the severity and the reason in the finding's file.
func wantSeverity(t *testing.T, s *Store, fd, sev, reason string) {
	t.Helper()
	ref := load(t, s, fd)
	if m := ref.F.Meta; m.Severity != sev || m.SeverityReason != reason {
		t.Fatalf("severity %q, reason %q; want %q, %q", m.Severity, m.SeverityReason, sev, reason)
	}
	if reason == "" && strings.Contains(ref.F.RawMeta(), "severity_reason") {
		t.Fatalf("the key is left:\n%s", ref.F.RawMeta())
	}
}

// pushed replaces old by next in the finding's file and commits it, as a
// push would bring it.
func pushed(t *testing.T, dir, fd, old, next string) {
	t.Helper()
	b := raw(t, dir, eng, fd)
	if !strings.Contains(b, old) {
		t.Fatalf("%q is not in:\n%s", old, b)
	}
	if err := os.WriteFile(filepath.Join(dir, "engagements", eng, "findings", fd, "finding.md"), []byte(strings.Replace(b, old, next, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Join(dir, "engagements", eng), "commit", "-qam", "push")
}

// An override is written with its reason in one commit that names it, a
// severity back at the rating takes the reason along, and the bases
// returned are those of the file.
func TestOverrideSave(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.UpdateCVSS(eng, fd, vec98, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	save := func(fd string, ch CVSSChange, commit, sev, reason string) {
		t.Helper()
		got, err := s.UpdateCVSSRows(eng, fd, ch, alice)
		if err != nil {
			t.Fatalf("%s: %v", commit, err)
		}
		if c := last(t, dir, "%s"); c != commit {
			t.Fatalf("commit %q, want %q", c, commit)
		}
		wantSeverity(t, s, fd, sev, reason)
		if want := CVSSRowHashes(load(t, s, fd).F.Meta); !maps.Equal(got, want) || want[SeverityRow] == "" {
			t.Fatalf("%s: returned bases %v, of the file %v", commit, got, want)
		}
	}
	save(fd, CVSSChange{Severity: ptr("medium"), SeverityReason: " lab host\r\nno data \r\n"}, "F-001: override severity medium", "medium", "lab host\nno data")
	save(fd, CVSSChange{Severity: ptr("medium"), SeverityReason: "test data"}, "F-001: edit severity reason", "medium", "test data")
	save(fd, CVSSChange{Severity: ptr("low"), SeverityReason: "test data"}, "F-001: override severity low", "low", "test data")
	save(fd, CVSSChange{Severity: ptr("critical")}, "F-001: clear severity override", "critical", "")
	save(fd, CVSSChange{Reasons: map[string]string{"AC": "no race"}, Severity: ptr("medium"), SeverityReason: "lab host"}, "F-001: edit CVSS reason AC, override severity medium", "medium", "lab host")
	// the vector and the override in one change
	save(fd, CVSSChange{Vector: ptr(vec81), Severity: ptr("medium"), SeverityReason: "lab host"}, "F-001: set CVSS 8.1, override severity medium", "medium", "lab host")
	f2, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	save(f2.Dir, CVSSChange{Vector: ptr(vec98), Severity: ptr("medium"), SeverityReason: "lab host"}, "F-002: set CVSS 9.8, override severity medium", "medium", "lab host")
}

// What is no override is refused in words that say why, and nothing is
// written.
func TestOverrideRefused(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.UpdateCVSS(eng, fd, vec98, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	bare, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	for _, c := range []struct{ name, fd, sev, reason, want string }{
		{"no reason", fd, "medium", "", "severity medium needs a reason: the CVSS rating is critical"},
		{"a blank reason", fd, "medium", "  \r\n ", "severity medium needs a reason: the CVSS rating is critical"},
		{"a reason with the rating", fd, "critical", "lab host", "severity critical is the CVSS rating; it takes no reason"},
		{"an unknown severity", fd, "urgent", "lab host", "unknown severity urgent (configured: critical, high, medium, low, info)"},
		{"no severity", fd, "", "lab host", "choose a severity"},
		{"no vector", bare.Dir, "medium", "lab host", "set a CVSS vector first"},
	} {
		_, err := s.UpdateCVSSRows(eng, c.fd, CVSSChange{Severity: &c.sev, SeverityReason: c.reason}, alice)
		if !errors.Is(err, ErrInvalidValue) || err.Error() != ErrInvalidValue.Error()+": "+c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if last(t, dir, "%H") != head {
		t.Fatal("a refused change made a commit")
	}
}

// An edit that does not name the severity keeps an override while the
// vector's rating stays, and drops it with its reason when the rating
// changes. A cleared vector leaves the severity as a manual one.
func TestOverrideFollowsVector(t *testing.T) {
	s, dir, fd := newFinding(t)
	override(t, s, fd)
	edit := func(ch CVSSChange, commit string) {
		t.Helper()
		got, err := s.UpdateCVSSRows(eng, fd, ch, alice)
		if err != nil {
			t.Fatalf("%s: %v", commit, err)
		}
		if c := last(t, dir, "%s"); c != "F-001: "+commit {
			t.Fatalf("commit %q, want %q", c, commit)
		}
		if want := CVSSRowHashes(load(t, s, fd).F.Meta); !maps.Equal(got, want) {
			t.Fatalf("%s: returned bases %v, of the file %v", commit, got, want)
		}
	}
	edit(CVSSChange{Reasons: map[string]string{"AC": "no race"}}, "edit CVSS reason AC")
	wantSeverity(t, s, fd, "medium", "lab host")
	edit(CVSSChange{Vector: ptr(vec91)}, "set CVSS 9.1")
	wantSeverity(t, s, fd, "medium", "lab host")
	edit(CVSSChange{Vector: ptr(vec81)}, "set CVSS 8.1")
	wantSeverity(t, s, fd, "high", "")

	override(t, s, fd)
	if err := s.UpdateCVSS(eng, fd, "", nil, "", alice); err != nil {
		t.Fatal(err)
	}
	wantSeverity(t, s, fd, "medium", "")

	// a pushed file's own quoting stays while the text does
	override(t, s, fd)
	pushed(t, dir, fd, "severity_reason: lab host\n", "severity_reason: 'lab host'\n")
	edit(CVSSChange{Reasons: map[string]string{"AC": "still no race"}}, "edit CVSS reason AC")
	if b := raw(t, dir, eng, fd); !strings.Contains(b, "\nseverity_reason: 'lab host'\n") {
		t.Fatalf("the reason's line changed:\n%s", b)
	}
	// a reason left without its vector goes with a manual severity
	pushed(t, dir, fd, "cvss: "+vec98+"\n", "cvss: \"\"\n")
	if err := s.UpdateSeverity(eng, fd, "low", "", alice); err != nil {
		t.Fatal(err)
	}
	wantSeverity(t, s, fd, "low", "")
}

// The severity is a row of its own: an edit of it is refused once it
// changed, other rows are not held up by it, and a vector that would drop an
// override made meanwhile is refused.
func TestOverrideBases(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.UpdateCVSS(eng, fd, vec98, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	m := load(t, s, fd).F.Meta
	read, table := CVSSRowHashes(m), CVSSHash(m)
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Severity: ptr("medium"), SeverityReason: "lab host", Bases: map[string]string{SeverityRow: read[SeverityRow]}}, bob); err != nil {
		t.Fatal(err)
	}
	refused := func(name string, ch CVSSChange) {
		t.Helper()
		before := raw(t, dir, eng, fd)
		if _, err := s.UpdateCVSSRows(eng, fd, ch, alice); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: %v", name, err)
		}
		if raw(t, dir, eng, fd) != before {
			t.Fatalf("%s: the file changed", name)
		}
	}
	refused("a second edit", CVSSChange{Severity: ptr("low"), SeverityReason: "mine", Bases: map[string]string{SeverityRow: read[SeverityRow]}})
	refused("a second edit over the whole state", CVSSChange{Severity: ptr("low"), SeverityReason: "mine", Table: table})
	refused("a severity without its base", CVSSChange{Severity: ptr("low"), SeverityReason: "mine", Bases: map[string]string{"AC": read["AC"]}})
	refused("a rating that drops it", CVSSChange{Vector: ptr(vec81), Bases: map[string]string{CVSSRow: read[CVSSRow], SeverityRow: read[SeverityRow]}})

	// another row, and a vector of the same rating, pass over it
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Reasons: map[string]string{"AC": "no race"}, Bases: map[string]string{"AC": read["AC"]}}, alice); err != nil {
		t.Fatalf("another row: %v", err)
	}
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Vector: ptr(vec91), Bases: map[string]string{CVSSRow: read[CVSSRow], SeverityRow: read[SeverityRow]}}, alice); err != nil {
		t.Fatalf("the same rating: %v", err)
	}
	wantSeverity(t, s, fd, "medium", "lab host")
	// the state as it is now
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Severity: ptr("low"), SeverityReason: "mine", Table: CVSSHash(load(t, s, fd).F.Meta)}, alice); err != nil {
		t.Fatalf("over the state now: %v", err)
	}
	// a vector sent without the severity's base drops it unchecked
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Vector: ptr(vec81), Bases: map[string]string{CVSSRow: RowHash(vec91)}}, alice); err != nil {
		t.Fatalf("without the severity's base: %v", err)
	}
	wantSeverity(t, s, fd, "high", "")
}

// Without an override the bases are what they always were, also for a
// severity that differs without a reason: a page open across an upgrade
// still saves.
func TestOverrideHashesOfOldFiles(t *testing.T) {
	for _, sev := range []string{"critical", "medium", ""} {
		m := finding.Meta{Severity: sev, CVSS: vec98, CVSSReasons: map[string]string{"AC": "no race", "AV": "internet"}}
		plain := BodyHash(m.CVSS + "\x00" + sortedPairs(m.CVSSReasons))
		if CVSSHash(m) != plain || SeverityHash(m) != BodyHash(sev) {
			t.Errorf("severity %q: the bases changed", sev)
		}
		if h := CVSSRowHashes(m); h[SeverityRow] != BodyHash(sev) || h[CVSSRow] != RowHash(m.CVSS) {
			t.Errorf("severity %q: row bases %v", sev, h)
		}
	}
	over := finding.Meta{Severity: "medium", CVSS: vec98, SeverityReason: " lab\r\nhost "}
	if over2 := (finding.Meta{Severity: "medium", CVSS: vec98}); CVSSHash(over) == CVSSHash(over2) || SeverityHash(over) == SeverityHash(over2) {
		t.Error("an override has the bases of none")
	}
	if SeverityHash(over) != OverrideHash("medium", "lab\nhost") || SeverityHash(over) == OverrideHash("medium", "lab") || SeverityHash(over) == OverrideHash("low", "lab\nhost") {
		t.Error("the base of an override is not its severity and cleaned reason")
	}
}

// Save all: an override is a part as any other, and one without a reason
// refuses them all.
func TestEditPartsOverride(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.UpdateCVSS(eng, fd, vec98, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	over := CVSSChange{Severity: ptr("medium"), SeverityReason: "lab host", Bases: map[string]string{SeverityRow: SeverityHash(load(t, s, fd).F.Meta)}}
	before := commitCount(t, dir)
	if err := s.EditParts(eng, fd, []Part{SectionEdit{Name: "Impact", Body: "Database read"}, over}, alice); err != nil {
		t.Fatal(err)
	}
	if n, c := commitCount(t, dir), last(t, dir, "%s"); n != before+1 || c != "F-001: edit Impact, override severity medium" {
		t.Fatalf("%d commits, %q", n-before, c)
	}
	wantSeverity(t, s, fd, "medium", "lab host")
	// the same again, over its old base
	if err := s.EditParts(eng, fd, []Part{over}, alice); err != nil || commitCount(t, dir) != before+1 {
		t.Fatalf("the same override: %v, commit %q", err, last(t, dir, "%s"))
	}
	err := s.EditParts(eng, fd, []Part{SectionEdit{Name: "Impact", Body: "Nothing"}, CVSSChange{Severity: ptr("low"), SeverityReason: " "}}, alice)
	var pe PartErrors
	if !errors.As(err, &pe) || len(pe) != 1 || !errors.Is(pe[1], ErrInvalidValue) || commitCount(t, dir) != before+1 {
		t.Fatalf("a blank reason: %v", err)
	}
}

// A retest takes the override along as a copy of its own; a merge moves
// none, whatever the source has.
func TestOverrideCopies(t *testing.T) {
	s, dir, fd := newFinding(t)
	override(t, s, fd)
	whileComplete(t, s, eng, "F-001", func() {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
	copied, err := s.Finding("rt", fd)
	if err != nil {
		t.Fatal(err)
	}
	if m := copied.F.Meta; m.Severity != "medium" || m.SeverityReason != "lab host" || m.CVSS != vec98 {
		t.Fatalf("the copy %+v", m)
	}
	before := raw(t, dir, eng, fd)
	if _, err := s.UpdateCVSSRows("rt", fd, CVSSChange{Severity: ptr("critical")}, uDora); err != nil {
		t.Fatal(err)
	}
	if b := raw(t, dir, "rt", fd); strings.Contains(b, "severity_reason") || !strings.Contains(b, "severity: critical") {
		t.Fatalf("the copy after its clear:\n%s", b)
	}
	if raw(t, dir, eng, fd) != before {
		t.Fatal("the source changed with its copy")
	}

	for _, c := range []struct {
		title, sev, reason string
	}{{"Login", "critical", ""}, {"Export", "low", "their own"}} {
		src, err := s.CreateFinding(eng, "Search", alice)
		if err != nil {
			t.Fatal(err)
		}
		override(t, s, src.Dir)
		if err := s.UpdateSection(eng, src.Dir, "Impact", "Database read", "", alice); err != nil {
			t.Fatal(err)
		}
		dst, err := s.CreateFinding(eng, c.title, alice)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpdateCVSSRows(eng, dst.Dir, CVSSChange{Vector: ptr(vec91), Severity: &c.sev, SeverityReason: c.reason}, alice); err != nil {
			t.Fatal(err)
		}
		if err := s.Merge(eng, src.Dir, dst.Dir, uDora); err != nil {
			t.Fatal(err)
		}
		wantSeverity(t, s, dst.Dir, c.sev, c.reason)
		if v := load(t, s, dst.Dir).F.Meta.CVSS; v != vec91 {
			t.Fatalf("%s: the vector is %s", c.title, v)
		}
	}
}

// An override is an edit of the content as any other: a director's on a
// complete finding keeps the approval, one in verification ends the
// sign-offs, and in the simple workflow any account makes it.
func TestOverrideByStatus(t *testing.T) {
	over := CVSSChange{Severity: ptr("medium"), SeverityReason: "lab host"}
	cleared := func() (*Store, string) {
		s, _, fd := ready(t)
		if err := s.UpdateCVSS(eng, fd, vec98, map[string]string{"C": "every table", "I": "every table", "A": "drops tables"}, "", alice); err != nil {
			t.Fatal(err)
		}
		if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
			t.Fatal(err)
		}
		if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
			t.Fatal(err)
		}
		return s, fd
	}
	s, fd := cleared()
	if _, err := s.UpdateCVSSRows(eng, fd, over, uAlice); err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "verification" || len(m.ClearedBy) != 0 {
		t.Fatalf("in verification: %s, cleared by %v", m.Status, m.ClearedBy)
	}

	s, fd = cleared()
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateCVSSRows(eng, fd, over, uAlice); !denied(err) {
		t.Fatalf("the author on a complete finding: %v", err)
	}
	wantSeverity(t, s, fd, "critical", "")
	if _, err := s.UpdateCVSSRows(eng, fd, over, uDora); err != nil {
		t.Fatal(err)
	}
	wantSeverity(t, s, fd, "medium", "lab host")
	if st := load(t, s, fd).F.Meta.Status; st != "complete" {
		t.Fatalf("a director's override: %s", st)
	}

	s, _, fd = simpleDraft(t)
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Vector: ptr(vec98), Severity: ptr("medium"), SeverityReason: "lab host"}, sAnna); err != nil {
		t.Fatal(err)
	}
	wantSeverity(t, s, fd, "medium", "lab host")
}

// A template holds no override: a pushed one that has a reason loses it with
// the next vector, and passes none to a finding made from it.
func TestTemplateTakesNoOverride(t *testing.T) {
	s, _ := withEngagement(t)
	err := s.SaveTemplate("hsts", alice, func(*finding.Finding) (*finding.Finding, error) {
		f := s.NewTemplate("HSTS")
		for _, kv := range [][2]string{{"severity", "medium"}, {"cvss", vec98}, {"severity_reason", "lab host"}} {
			if err := f.SetMeta(kv[0], kv[1]); err != nil {
				return nil, err
			}
		}
		return f, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.CreateFindingFrom(eng, "HSTS on api", "hsts", alice)
	if err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, ref.Dir).F; m.Meta.CVSS != vec98 || strings.Contains(m.RawMeta(), "severity_reason") {
		t.Fatalf("the finding made from it:\n%s", m.RawMeta())
	}
	for _, c := range []struct {
		ch        CVSSChange
		cvss, sev string
	}{
		// the same rating: a finding would keep its override here
		{CVSSChange{Vector: ptr(vec91)}, vec91, "critical"},
		// a severity named with its reason: a finding would take it
		{CVSSChange{Vector: ptr(vec81), Severity: ptr("low"), SeverityReason: "lab host"}, vec81, "high"},
	} {
		if _, err := s.UpdateTemplateCVSS("hsts", c.ch, alice); err != nil {
			t.Fatal(err)
		}
		tp, err := s.Template("hsts")
		if err != nil {
			t.Fatal(err)
		}
		if m := tp.F.Meta; m.CVSS != c.cvss || m.Severity != c.sev || strings.Contains(tp.F.RawMeta(), "severity_reason") {
			t.Fatalf("the template, want %s:\n%s", c.sev, tp.F.RawMeta())
		}
	}
}
