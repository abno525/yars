package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// The key was unknown before there was a risk, so a file may hold anything
// there: every form loads. A list or a map reads as "~", which is no severity.
func TestEngagementRiskRead(t *testing.T) {
	for src, want := range map[string]RiskName{
		"":                "",
		"risk: high\n":    "high",
		"risk:\n":         "",
		"risk: ~\n":       "",
		"risk: \"\"\n":    "",
		"risk: 3\n":       "3",
		"risk: true\n":    "true",
		"risk: [a]\n":     "~",
		"risk: []\n":      "~",
		"risk: {a: b}\n":  "~",
		"risk:\n  - a\n":  "~",
		"risk:\n  a: b\n": "~",
	} {
		e, err := ParseEngagement([]byte("name: A\ntype: pentest\n" + src))
		if err != nil || e.Risk != want || e.Name != "A" || e.Type != "pentest" {
			t.Errorf("%q: %+v %v, want the risk %q", src, e, err, want)
		}
	}
}

// A director sets the overall risk in the engagement's Settings: the risk key
// of engagement.yaml, with one commit each time. The file keeps its comments
// and its other keys, and a save of another value keeps the risk.
func TestUpdateEngagementRisk(t *testing.T) {
	s, dir := withEngagement(t)
	const hand = "# kept by the delivery team\nclient: ACME Corp # billed monthly\nscope:\n    - app.example\ntype: pentest\nname: ACME web\n"
	pushEngagementYAML(t, s, dir, hand)
	save := func(change func(e *Engagement)) {
		t.Helper()
		head := last(t, dir, "%H")
		e, err := s.Engagement(eng)
		if err != nil {
			t.Fatal(err)
		}
		change(&e)
		if err := s.UpdateEngagement(e, uDora); err != nil {
			t.Fatal(err)
		}
		if got := last(t, dir, "%P|%an|%s"); got != head+"|dora|engagement "+eng+": settings" {
			t.Fatalf("not one commit: %s", got)
		}
	}
	check := func(what, want string) {
		t.Helper()
		if got := engFile(t, dir); got != want {
			t.Fatalf("%s:\n%s\nwant:\n%s", what, got, want)
		}
	}
	save(func(e *Engagement) { e.Risk = "high" })
	check("set", hand+"risk: high\n")
	save(func(e *Engagement) { e.Risk = "low" })
	check("changed", hand+"risk: low\n")
	renamed := strings.Replace(hand, "name: ACME web", "name: ACME portal", 1)
	save(func(e *Engagement) { e.Name = "ACME portal" })
	check("another value saved", renamed+"risk: low\n")

	e, err := s.Engagement(eng)
	if err != nil || e.Risk != "low" {
		t.Fatalf("read back: %+v %v", e, err)
	}
	e.Risk = "extreme"
	if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": risk must be one of: critical, high, medium, low, info") {
		t.Fatalf("no severity: %v", err)
	}
	e.Risk = "high"
	if err := s.UpdateEngagement(e, uAlice); !denied(err) {
		t.Fatalf("a pentester: %v", err)
	}
	check("after the refusals", renamed+"risk: low\n")
	save(func(e *Engagement) { e.Risk = "" })
	check("taken away", renamed)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("an archived engagement: %v", err)
	}
	check("archived", renamed)
}

// In the simple workflow everyone sets it.
func TestUpdateEngagementRiskSimple(t *testing.T) {
	s, dir := newSimpleStore(t)
	e, err := s.Engagement(eng)
	if err != nil {
		t.Fatal(err)
	}
	e.Risk = "medium"
	if err := s.UpdateEngagement(e, sBen); err != nil || !strings.HasSuffix(engFile(t, dir), "\nrisk: medium\n") {
		t.Fatalf("%v\n%s", err, engFile(t, dir))
	}
}

// A value from before there was a risk, and a severity dropped since, stay
// until someone picks another: only a change is checked.
func TestUpdateEngagementOldRisk(t *testing.T) {
	s, dir := withEngagement(t)
	for _, old := range []string{"risk: extreme\n", "risk: [a, b]\n", "risk:\n  a: b\n  c: d\n"} {
		pushEngagementYAML(t, s, dir, "name: ACME web\ntype: pentest\n"+old+"brand: acme\n")
		e, err := s.Engagement(eng)
		if err != nil {
			t.Fatalf("%q: %v", old, err)
		}
		e.Name = "ACME portal"
		if err := s.UpdateEngagement(e, uDora); err != nil {
			t.Fatalf("%q: a new name: %v", old, err)
		}
		if got := engFile(t, dir); got != "name: ACME portal\ntype: pentest\n"+old+"brand: acme\n" {
			t.Fatalf("%q was not kept:\n%s", old, got)
		}
		e.Risk = "worse"
		if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("%q: another unknown value: %v", old, err)
		}
		e.Risk = ""
		if err := s.UpdateEngagement(e, uDora); err != nil {
			t.Fatalf("%q: taken away: %v", old, err)
		}
		if got := engFile(t, dir); got != "name: ACME portal\ntype: pentest\nbrand: acme\n" {
			t.Fatalf("%q taken away:\n%s", old, got)
		}
	}
	// a list the splice cannot cut out whole: refused, the file as it was
	const odd = "name: ACME web\ntype: pentest\nrisk: [a,\nb]\nbrand: acme\n"
	if err := os.WriteFile(filepath.Join(dir, "engagements", eng, "engagement.yaml"), []byte(odd), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := s.Engagement(eng)
	if err != nil || e.Risk != "~" {
		t.Fatalf("a list over lines at the first column: %+v %v", e, err)
	}
	e.Risk = "high"
	if err := s.UpdateEngagement(e, uDora); !errors.Is(err, ErrInvalidValue) || engFile(t, dir) != odd {
		t.Fatalf("%v\n%s", err, engFile(t, dir))
	}
}

// A retest has a result of its own: it does not take its source's risk.
func TestRetestTakesNoRisk(t *testing.T) {
	s, dir := srcFixture(t)
	pushEngagementYAML(t, s, dir, "name: ACME web\ntype: pentest\nrisk: high\n")
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if e, err := s.Engagement("rt"); err != nil || e.Risk != "" {
		t.Fatalf("the retest: %+v %v", e, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "engagements", "rt", "engagement.yaml")); strings.Contains(string(b), "risk") {
		t.Fatalf("the retest's file:\n%s", b)
	}
}

// withRisk is an engagement of the store whose overall risk is risk.
func withRisk(t *testing.T, s *Store, id string, risk RiskName) {
	t.Helper()
	if err := s.CreateEngagement(Engagement{ID: id, Name: id, Risk: risk}, alice); err != nil {
		t.Fatal(err)
	}
}

// riskOf is the overall risk of engagement id as its file has it.
func riskOf(t *testing.T, s *Store, id string) RiskName {
	t.Helper()
	e, err := s.Engagement(id)
	if err != nil {
		t.Fatal(err)
	}
	return e.Risk
}

// A severity in use as an overall risk is in use: the refusal names the
// engagement.
func TestDroppedInUseRisk(t *testing.T) {
	s, _ := newStore(t)
	cfg := config.Default()
	cfg.Severities = append(slices.Clone(cfg.Severities), "extreme")
	s.SetConfig(cfg)
	withRisk(t, s, "acme", "extreme")
	withRisk(t, s, "beta", "high")
	withRisk(t, s, "gamma", "")
	uses, err := s.DroppedInUse(cfg, config.Default(), nil)
	if err != nil || len(uses) != 1 {
		t.Fatalf("uses %+v %v", uses, err)
	}
	if got := uses[0].String(); got != `severity "extreme" is still used by: engagement acme. Change those engagements first, then remove the name.` {
		t.Errorf("one engagement: %s", got)
	}
	ref, err := s.CreateFinding("beta", "Old one", alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSeverity("beta", ref.Dir, "extreme", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive("acme", m17Dir); err != nil {
		t.Fatal(err)
	}
	uses, err = s.DroppedInUse(cfg, config.Default(), nil)
	if err != nil || len(uses) != 1 || !slices.Equal(uses[0].Findings, []string{"beta/F-001", "engagement acme"}) {
		t.Fatalf("a finding and an archived engagement: %+v %v", uses, err)
	}
	for want, users := range map[string][]string{
		"findings":                            {"acme/F-001"},
		"engagements":                         {"engagement acme"},
		"templates":                           {"template a.md"},
		"findings and engagements":            {"acme/F-001", "engagement acme"},
		"findings and templates":              {"acme/F-001", "template a.md"},
		"engagements and templates":           {"engagement acme", "template a.md"},
		"findings, engagements and templates": {"acme/F-001", "engagement acme", "template a.md"},
	} {
		if got := usersOf(users); got != want {
			t.Errorf("%v: %s, want %s", users, got, want)
		}
	}
}

// A renamed severity is renamed where it is an overall risk too, archived
// engagements as well: one commit each. The findings alone are returned.
func TestRenameSeverityRisk(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.UpdateSeverity(eng, fd, "low", "", alice); err != nil {
		t.Fatal(err)
	}
	const hand = "# by hand\nname: ACME web\ntype: pentest\nrisk: low # agreed\nbrand: acme\n"
	pushEngagementYAML(t, s, dir, hand)
	withRisk(t, s, "old", "low")
	withRisk(t, s, "other", "medium")
	withRisk(t, s, "none", "")
	if err := s.Archive("old", m17Dir); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameConflict("severity", map[string]string{"low": "minor"}); err != nil {
		t.Fatal(err)
	}
	changed, err := s.RenameNames("severity", map[string]string{"low": "minor"}, alice)
	if err != nil || !slices.Equal(changed, []string{eng + "/F-001"}) {
		t.Fatalf("changed %v %v", changed, err)
	}
	if got := engFile(t, dir); got != strings.Replace(hand, "risk: low", "risk: minor", 1) {
		t.Fatalf("engagement.yaml:\n%s", got)
	}
	if got := subjects(t, filepath.Join(dir, "engagements", eng), "2"); !slices.Equal(got, []string{"engagement " + eng + ": rename severity low to minor", "F-001: rename severity low to minor"}) {
		t.Fatalf("commits %v", got)
	}
	if got := subjects(t, filepath.Join(dir, "engagements", "old"), "2"); riskOf(t, s, "old") != "minor" || !slices.Equal(got, []string{"engagement old: rename severity low to minor", "engagement old: archive"}) {
		t.Fatalf("archived: %q, commits %v", riskOf(t, s, "old"), got)
	}
	for id, want := range map[string]RiskName{"other": "medium", "none": ""} {
		if got := subjects(t, filepath.Join(dir, "engagements", id), "2"); riskOf(t, s, id) != want || len(got) != 1 {
			t.Errorf("%s: %q, commits %v", id, riskOf(t, s, id), got)
		}
	}
	// two names that change places: each risk moves once
	if _, err := s.RenameNames("severity", map[string]string{"minor": "medium", "medium": "minor"}, alice); err != nil {
		t.Fatal(err)
	}
	if a, b := riskOf(t, s, "old"), riskOf(t, s, "other"); a != "medium" || b != "minor" {
		t.Fatalf("after the swap: %s and %s", a, b)
	}
	// a section of the same name is no severity
	if _, err := s.RenameNames("section", map[string]string{"medium": "Impact"}, alice); err != nil || riskOf(t, s, "old") != "medium" {
		t.Fatalf("a section renamed: %q %v", riskOf(t, s, "old"), err)
	}
}

// An engagement.yaml the rename could not rewrite stops it beforehand.
func TestRenameConflictRisk(t *testing.T) {
	s, dir := withEngagement(t)
	const flow = "{name: A, type: pentest, risk: low}\n"
	p := filepath.Join(dir, "engagements", eng, "engagement.yaml")
	if err := os.WriteFile(p, []byte(flow), 0o600); err != nil {
		t.Fatal(err)
	}
	to := map[string]string{"low": "minor"}
	err := s.RenameConflict("severity", to)
	if !errors.Is(err, ErrInvalidValue) || !strings.HasPrefix(err.Error(), "engagements/"+eng+": ") || !strings.Contains(err.Error(), "engagement.yaml is not written one key per line") {
		t.Fatalf("conflict: %v", err)
	}
	if _, err := s.RenameNames("severity", to, alice); !errors.Is(err, ErrInvalidValue) || engFile(t, dir) != flow {
		t.Fatalf("the rename: %v\n%s", err, engFile(t, dir))
	}
	// another severity is not its risk
	if err := s.RenameConflict("severity", map[string]string{"medium": "minor"}); err != nil {
		t.Fatal(err)
	}
}
