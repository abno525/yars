package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestParseOrder(t *testing.T) {
	for _, tc := range []struct {
		file string
		want []string
	}{
		{"findings:\n  - F-007\n  - F-002\n", []string{"F-007", "F-002"}},
		{"findings: [F-007, 12]\n", []string{"F-007", "12"}},
		{"# the critical ones first\nfindings:\n  - F-007 # login\n", []string{"F-007"}},
		{"", nil},
		{"# nothing yet\n", nil},
		{"findings:\n", nil},
		{"findings: []\n", nil},
	} {
		got, err := ParseOrder([]byte(tc.file))
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%q: %q %v", tc.file, got, err)
		}
	}
	many := "findings:\n"
	for i := range 5001 {
		many += "  - F-" + strconv.Itoa(i) + "\n"
	}
	for file, want := range map[string]string{
		"findings:\n  - F-007\nby: alice\n":       `unknown key "by"`,
		"findings:\n  - F-007\n  - F-007\n":       "F-007 is there twice",
		"findings:\n  - ../x\n":                   `"../x" is no finding ID`,
		"findings:\n  -\n":                        `"" is no finding ID`,
		"findings:\n  first: F-007\n":             "findings is not a list",
		"findings: F-007\n":                       "findings is not a list",
		"findings:\n  - [F-007]\n":                "findings is not a list of IDs",
		"- F-007\n":                               "the file has one key, findings",
		"findings: [F-1]\nfindings: [F-2]\n":      `the key "findings" is there twice`,
		"findings:\n  - F-1\n---\nfindings: []\n": "the file is one YAML document",
		"findings: [F-1\n":                        "yaml:",
		many:                                      "more than 5000 findings",
	} {
		got, err := ParseOrder([]byte(file))
		if err == nil || got != nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%.40q: %q %v, want %s", file, got, err, want)
		}
	}
}

func orderFile(dir string) string {
	return filepath.Join(dir, "engagements", eng, "report", "order.yaml")
}

func TestSetReportOrder(t *testing.T) {
	s, dir := srcFixture(t)
	if err := s.AddMembers(eng, []string{"alice"}, uDora); err != nil {
		t.Fatal(err)
	}
	read := func() (ids []string, base string) {
		t.Helper()
		ids, base, err := s.ReportOrder(eng)
		if err != nil {
			t.Fatal(err)
		}
		return ids, base
	}
	ids, none := read()
	if ids != nil || none != BodyHash("") {
		t.Fatalf("without a file: %q %q", ids, none)
	}
	start := last(t, dir, "%H")
	if err := s.SetReportOrder(eng, nil, none, uAlice); err != nil || last(t, dir, "%H") != start {
		t.Fatalf("a reset without a file: %v, %s", err, last(t, dir, "%s"))
	}

	want := []string{"F-003", "F-001"}
	if err := s.SetReportOrder(eng, want, none, uAlice); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|report: order of findings" {
		t.Fatalf("commit %q", got)
	}
	if b, _ := os.ReadFile(orderFile(dir)); string(b) != "findings:\n  - F-003\n  - F-001\n" {
		t.Fatalf("file %q", b)
	}
	ids, base := read()
	if !slices.Equal(ids, want) {
		t.Fatalf("read back %q", ids)
	}
	saved := last(t, dir, "%H")
	if err := s.SetReportOrder(eng, want, base, uAlice); err != nil || last(t, dir, "%H") != saved {
		t.Fatalf("the same order again: %v, %s", err, last(t, dir, "%s"))
	}

	for what, tc := range map[string]struct {
		ids  []string
		base string
		want error
		says string
	}{
		"stale":   {[]string{"F-001"}, none, ErrConflict, ""},
		"no base": {[]string{"F-001"}, "", ErrConflict, ""},
		"unknown": {[]string{"F-001", "F-099"}, base, ErrInvalidValue, "F-099 is no finding of this engagement"},
		"folder":  {[]string{"F-001-sql-injection"}, base, ErrInvalidValue, "F-001-sql-injection is no finding"},
		"case":    {[]string{"f-001"}, base, ErrInvalidValue, "f-001 is no finding"},
		"twice":   {[]string{"F-001", "F-001"}, base, ErrInvalidValue, "F-001 is there twice"},
		"path":    {[]string{"../x"}, base, ErrInvalidValue, "is no finding ID"},
	} {
		err := s.SetReportOrder(eng, tc.ids, tc.base, uAlice)
		if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := s.SetReportOrder(eng, []string{"F-001"}, base, uLena); !errors.Is(err, ErrNotFound) {
		t.Errorf("not on the team: %v", err)
	}
	if err := s.SetReportOrder("nope", []string{"F-001"}, base, uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("no engagement: %v", err)
	}
	if ids, b := read(); !slices.Equal(ids, want) || b != base || last(t, dir, "%H") != saved {
		t.Fatalf("a refused save changed the order: %q", ids)
	}

	// an ID that was in the file stays allowed when its finding is gone
	if err := os.WriteFile(orderFile(dir), []byte("findings: [F-099, F-001]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, base = read()
	if err := s.SetReportOrder(eng, []string{"F-001", "F-099"}, base, uDora); err != nil {
		t.Fatalf("an ID from before: %v", err)
	}

	_, base = read()
	if err := s.SetReportOrder(eng, nil, base, uAlice); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orderFile(dir)); !os.IsNotExist(err) {
		t.Fatalf("the reset left the file: %v", err)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|report: order of findings" {
		t.Fatalf("commit of the reset %q", got)
	}
	if _, b := read(); b != none {
		t.Fatalf("base after the reset %q", b)
	}

	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.SetReportOrder(eng, want, none, uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("archived: %v", err)
	}
}

func TestSetReportOrderSimple(t *testing.T) {
	s, dir, _ := simpleDraft(t)
	if err := s.SetReportOrder(eng, []string{"F-001"}, BodyHash(""), sBen); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%an|%s"); got != "ben|report: order of findings" {
		t.Fatalf("commit %q", got)
	}
}

// A file nobody can read (a commit made on the server) is read as an error
// with the base to save over it: a save and a reset repair it.
func TestSetReportOrderRepairs(t *testing.T) {
	for _, ids := range [][]string{{"F-002", "F-001"}, nil} {
		s, dir := srcFixture(t)
		if err := os.MkdirAll(filepath.Dir(orderFile(dir)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(orderFile(dir), []byte("findings: F-001\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		git(t, filepath.Join(dir, "engagements", eng), "add", "report/order.yaml")
		git(t, filepath.Join(dir, "engagements", eng), "commit", "-qm", "by hand")
		got, base, err := s.ReportOrder(eng)
		if err == nil || got != nil || !strings.Contains(err.Error(), "findings is not a list") || base != BodyHash("findings: F-001\n") {
			t.Fatalf("read %q %q %v", got, base, err)
		}
		if err := s.SetReportOrder(eng, ids, base, uDora); err != nil {
			t.Fatalf("%q: %v", ids, err)
		}
		if got, _, err := s.ReportOrder(eng); err != nil || !slices.Equal(got, ids) {
			t.Fatalf("repaired to %q %v", got, err)
		}
	}
}

func TestRetestTakesNoOrder(t *testing.T) {
	s, dir := srcFixture(t)
	if err := s.SetReportOrder(eng, []string{"F-003", "F-001"}, BodyHash(""), uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if ids, _, err := s.ReportOrder("rt"); ids != nil || err != nil {
		t.Fatalf("the retest has the order %q %v", ids, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", "rt", "report", "order.yaml")); !os.IsNotExist(err) {
		t.Fatalf("the retest has the file: %v", err)
	}
}
