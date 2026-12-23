package store

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// Two CVSS 4.0 vectors, of another rating each.
const (
	vec40a = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	vec40b = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
)

// scoresIn is the default configuration of a team that scores in version.
func scoresIn(version string) config.Config {
	cfg := config.Default()
	cfg.CVSS = config.CVSSConfig{Version: version}
	return cfg
}

// A vector is of the team's version, or of the one the finding's complete
// vector has now.
func TestCVSSVersionRule(t *testing.T) {
	const other30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	for _, c := range []struct {
		team, old string
		v31, v40  bool
	}{
		{"3.1", "", true, false},
		{"3.1", "8.1", true, false},
		{"3.1", "CVSS:4.0/AV:N", true, false},
		{"3.1", vec81, true, false},
		{"3.1", vec40b, true, true},
		{"4.0", "", false, true},
		{"4.0", "8.1", false, true},
		{"4.0", "CVSS:3.1/AV:N", false, true},
		{"4.0", vec81, true, true},
		{"4.0", other30, true, true},
		{"4.0", vec40b, false, true},
	} {
		for vector, ok := range map[string]bool{vec98: c.v31, vec40a: c.v40} {
			v, err := CheckCVSS(scoresIn(c.team), vector, c.old)
			if ok && (err != nil || v.String() != vector) {
				t.Errorf("team %s, %q to %s: %v", c.team, c.old, vector, err)
			}
			if want := "CVSS vector " + vector + ": this server scores in CVSS " + c.team; !ok && (!errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), want)) {
				t.Errorf("team %s, %q to %s: %v, want %q", c.team, c.old, vector, err, want)
			}
		}
	}
	// the text is held to the vector's own version
	for vector, want := range map[string]string{
		other30: "is not written as this server's CVSS 3.1 vector; write " + vec98,
		strings.Replace(vec40a, "/AV:N/AC:L", "/AC:L/AV:N", 1): "is not written as this server's CVSS 4.0 vector; write " + vec40a,
	} {
		old := vec81
		if strings.HasPrefix(vector, "CVSS:4.0") {
			old = vec40b
		}
		for _, team := range []string{"3.1", "4.0"} {
			if _, err := CheckCVSS(scoresIn(team), vector, old); err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("team %s, %s: %v, want %q", team, vector, err, want)
			}
		}
	}
}

// A structure has a version there is and usual values of its metrics.
func TestCheckStructureCVSS(t *testing.T) {
	for _, tc := range []struct {
		version string
		std     map[string]string
		want    string
	}{
		{"3.1", map[string]string{"S": "U"}, ""},
		{"4.0", map[string]string{"AT": "N"}, ""},
		{"2.0", nil, `cvss.version "2.0" is not supported (3.1 or 4.0)`},
		{"4.0", map[string]string{"S": "U", "C": "N"}, "cvss.standard C, S: not CVSS 4.0 metrics; remove them"},
		{"4.0", map[string]string{"AT": "Q"}, `cvss.standard AT: invalid value "Q"`},
	} {
		c := config.Default()
		c.CVSS = config.CVSSConfig{Version: tc.version, Standard: tc.std}
		got := ""
		if err := CheckStructure(c); err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%s %v: %q, want %q", tc.version, tc.std, got, tc.want)
		}
	}
}

// The version is asked of the vector the file has when the change is
// written, not of the one it was read with.
func TestCVSSVersionUnderLock(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.UpdateCVSS(eng, fd, vec98, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	s.SetConfig(scoresIn("4.0"))
	if err := s.UpdateCVSS(eng, fd, vec81, nil, "", alice); err != nil {
		t.Fatalf("a 3.1 vector changed on a server in 4.0: %v", err)
	}
	read := CVSSRowHashes(load(t, s, fd).F.Meta)
	if err := s.UpdateCVSS(eng, fd, "", nil, "", bob); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	const want = "this server scores in CVSS 4.0"
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Vector: ptr(vec98)}, alice); !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("over a cleared vector: %v", err)
	}
	if _, err := s.UpdateCVSSRows(eng, fd, CVSSChange{Vector: ptr(vec98), Bases: read}, alice); !errors.Is(err, ErrConflict) {
		t.Fatalf("over a cleared vector, with its bases: %v", err)
	}
	// Save all: the refusal is the part's, and nothing is written
	err := s.EditParts(eng, fd, []Part{SectionEdit{Name: "Impact", Body: "Database read"}, CVSSChange{Vector: ptr(vec98)}}, alice)
	var pe PartErrors
	if !errors.As(err, &pe) || len(pe) != 1 || !errors.Is(pe[1], ErrInvalidValue) || !strings.HasSuffix(pe[1].Error(), want) {
		t.Fatalf("Save all: %v", err)
	}
	if last(t, dir, "%H") != head {
		t.Fatal("a refused vector made a commit")
	}
	if err := s.UpdateCVSS(eng, fd, vec40a, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateCVSS(eng, fd, vec98, nil, "", alice); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("back to 3.1: %v", err)
	}
	// a 4.0 vector on a server back in 3.1 is edited in 4.0, or moved
	s.SetConfig(scoresIn("3.1"))
	for _, v := range []string{vec40b, vec98} {
		if err := s.UpdateCVSS(eng, fd, v, nil, "", alice); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
	}
	if err := s.UpdateCVSS(eng, fd, vec40a, nil, "", alice); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("a 4.0 vector over a 3.1 one: %v", err)
	}
}

// A template follows the same rule.
func TestTemplateCVSSVersion(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	save := func(vector string) error {
		_, err := s.UpdateTemplateCVSS("hsts", CVSSChange{Vector: &vector}, alice)
		return err
	}
	if err := save(vec40a); !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), "this server scores in CVSS 3.1") {
		t.Fatalf("a 4.0 vector: %v", err)
	}
	s.SetConfig(scoresIn("4.0"))
	for _, v := range []string{vec98, vec40a} {
		if err := save(v); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
	}
	head := mainLast(t, dir, "%H")
	if err := save(vec98); !errors.Is(err, ErrInvalidValue) || mainLast(t, dir, "%H") != head {
		t.Fatalf("back to 3.1: %v", err)
	}
}

// A copy has the vector as its source has it, and is edited in that version: a
// finding made from a template and one in a retest.
func TestCopiesKeepVersion(t *testing.T) {
	s, dir, fd := newFinding(t)
	newTemplate(t, s, "hsts", "HSTS")
	if err := s.UpdateCVSS(eng, fd, vec98, map[string]string{"AC": "no race", "C": "every table"}, "", alice); err != nil {
		t.Fatal(err)
	}
	s.SetConfig(scoresIn("4.0"))

	made, err := s.CreateFindingFrom(eng, "HSTS on api", "hsts", alice)
	if err != nil {
		t.Fatal(err)
	}
	const tpl = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
	whileComplete(t, s, eng, "F-001", func() {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
	for _, c := range []struct {
		eng, dir, vector string
		reasons          int
	}{{eng, made.Dir, tpl, 0}, {"rt", fd, vec98, 2}} {
		ref, err := s.Finding(c.eng, c.dir)
		if err != nil {
			t.Fatal(err)
		}
		if m := ref.F.Meta; m.CVSS != c.vector || len(m.CVSSReasons) != c.reasons || !strings.Contains(raw(t, dir, c.eng, c.dir), "\ncvss: "+c.vector+"\n") {
			t.Fatalf("%s/%s: %s %v", c.eng, c.dir, m.CVSS, m.CVSSReasons)
		}
		if err := s.UpdateCVSS(c.eng, c.dir, vec81, nil, "", alice); err != nil {
			t.Fatalf("%s/%s edited in 3.1: %v", c.eng, c.dir, err)
		}
	}
}

// Only an edit of the vector writes its line: the quotes and the comment
// somebody gave it in a file stay through every other edit.
func TestCVSSLineKept(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.UpdateCVSS(eng, fd, vec98, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	const line = "\ncvss: \"" + vec98 + "\"   # from the client\n"
	pushed(t, dir, fd, "\ncvss: "+vec98+"\n", line)
	for _, c := range []struct {
		name string
		p    Part
	}{
		{"title", TitleEdit{Title: "SQL injection in search"}},
		{"details", DetailsEdit{Values: map[string]string{"Location": "/search"}}},
		{"assets", AssetsEdit{Rows: []finding.Asset{{Host: "app.example"}}}},
		{"section", SectionEdit{Name: "Impact", Body: "Database read"}},
		{"reason", CVSSChange{Reasons: map[string]string{"AC": "no race"}}},
		{"override", CVSSChange{Severity: ptr("medium"), SeverityReason: "lab host"}},
		{"the vector as it is", CVSSChange{Vector: ptr(vec98), Severity: ptr("critical")}},
	} {
		head := last(t, dir, "%H")
		if err := s.EditParts(eng, fd, []Part{c.p}, alice); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if last(t, dir, "%H") == head {
			t.Fatalf("%s: nothing was written", c.name)
		}
		if b := raw(t, dir, eng, fd); !strings.Contains(b, line) {
			t.Errorf("%s: the vector's line changed:\n%s", c.name, b)
		}
	}
	if err := s.UpdateCVSS(eng, fd, vec81, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	if v := load(t, s, fd).F.Meta.CVSS; v != vec81 {
		t.Fatalf("another vector: %s", v)
	}
}

// A reason is of a metric the vector has.
func TestReasonOfOtherVersion(t *testing.T) {
	s, dir, fd := newFinding(t)
	reason := func(key, text string) CVSSChange { return CVSSChange{Reasons: map[string]string{key: text}} }
	refused := func(ch CVSSChange, want string) {
		t.Helper()
		head := last(t, dir, "%H")
		if _, err := s.UpdateCVSSRows(eng, fd, ch, alice); !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), want) || last(t, dir, "%H") != head {
			t.Fatalf("%v, want %q", err, want)
		}
	}
	if err := s.UpdateCVSS(eng, fd, vec98, map[string]string{"AC": "no race", "C": "every table"}, "", alice); err != nil {
		t.Fatal(err)
	}
	refused(reason("AT", "none"), "AT is not a CVSS 3.1 base metric")
	s.SetConfig(scoresIn("4.0"))
	// the vector and the reason in one change: the new vector counts
	move := reason("C", "all of it")
	move.Vector = ptr(vec40a)
	refused(move, "C is not a CVSS 4.0 base metric")
	// a reason stays while its metric means the same, and an empty one of
	// the other version is no error
	move = reason("S", " ")
	move.Vector = ptr(vec40a)
	got, err := s.UpdateCVSSRows(eng, fd, move, alice)
	if err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, fd).F.Meta; m.CVSS != vec40a || len(m.CVSSReasons) != 1 || m.CVSSReasons["AC"] != "no race" {
		t.Fatalf("after the move: %s %v", m.CVSS, m.CVSSReasons)
	}
	if _, ok := got["VC"]; !ok || got["C"] != "" {
		t.Fatalf("the bases of a 4.0 vector: %v", got)
	}
	refused(reason("S", "one host"), "S is not a CVSS 4.0 base metric")
	if _, err := s.UpdateCVSSRows(eng, fd, reason("VC", "every table"), alice); err != nil {
		t.Fatal(err)
	}
	if c := last(t, dir, "%s"); c != "F-001: edit CVSS reason VC" {
		t.Fatalf("commit %q", c)
	}
}

// A file that moves its vector to the other version takes the reasons of
// metrics that are gone out; any other edit of it is not asked.
func TestReasonsLeftByAMove(t *testing.T) {
	parse := func(vector, reasons string) *finding.Finding {
		t.Helper()
		f, err := finding.Parse([]byte("---\nid: F-001\ntitle: X\nseverity: " + SeverityOf(finding.Meta{CVSS: vector}) + "\ncvss: " + vector + "\n" + reasons + "---\n\n## Impact\n\nx\n"))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	const old, odd = "cvss_reasons:\n    AC: no race\n    I: one table\n    C: every table\n", "cvss_reasons:\n    FOO: x\n"
	left := []string{"cvss_reasons C: not a CVSS 4.0 metric; remove it", "cvss_reasons I: not a CVSS 4.0 metric; remove it"}
	for _, c := range []struct {
		name   string
		f, old *finding.Finding
		want   []string
	}{
		{"moved, the reasons left", parse(vec40a, old), parse(vec98, old), left},
		{"moved without them", parse(vec40a, "cvss_reasons:\n    AC: no race\n"), parse(vec98, old), nil},
		{"another vector of the version", parse(vec40b, old), parse(vec40a, old), nil},
		{"an odd key, no move", parse(vec91, odd), parse(vec98, odd), nil},
		{"new", parse(vec40a, old), nil, nil},
	} {
		if ps := FindingProblems(scoresIn("4.0"), c.f, c.old); !slices.Equal(ps, c.want) {
			t.Errorf("%s: %q, want %q", c.name, ps, c.want)
		}
	}
}
