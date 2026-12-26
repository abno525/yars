package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/wstg"
)

func coverageFile(dir string) string {
	return filepath.Join(dir, "engagements", eng, "report", "coverage.yaml")
}

// coverageNow is the test engagement's report/coverage.yaml, "" without one.
func coverageNow(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(coverageFile(dir))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// commitCoverage puts text there with a commit made on the server.
func commitCoverage(t *testing.T, dir, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(coverageFile(dir)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(coverageFile(dir), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Join(dir, "engagements", eng), "add", "report/coverage.yaml")
	git(t, filepath.Join(dir, "engagements", eng), "commit", "-qm", "by hand")
}

func sameCoverage(a, b []CoverageRow) bool { return slices.EqualFunc(a, b, CoverageRow.Equal) }

func tested(id string) CoverageRow { return CoverageRow{Test: id, State: CoverageTested} }

func TestCleanCoverage(t *testing.T) {
	long := strings.Repeat("ä", 500)
	got, err := CleanCoverage("INFO", []CoverageRow{
		{Test: "WSTG-INFO-02", State: " not-applicable ", Note: "\tno \u202eserver "},
		{Test: "WSTG-INFO-03", Findings: []string{" ", ""}},
		{Test: "WSTG-INFO-01", State: "tested", Note: long, Findings: []string{" F-001", "F-1000", "F-001"}},
		{},
	})
	want := []CoverageRow{
		{Test: "WSTG-INFO-01", State: "tested", Note: long, Findings: []string{"F-001", "F-1000"}},
		{Test: "WSTG-INFO-02", State: "not-applicable", Note: "no server"},
	}
	if err != nil || !sameCoverage(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
	many := make([]string, maxCoverageFindings+1)
	for i := range many {
		many[i] = numberID(i + 1)
	}
	if _, err := CleanCoverage("INFO", []CoverageRow{{Test: "WSTG-INFO-01", State: "tested", Findings: many[1:]}}); err != nil {
		t.Errorf("%d findings: %v", maxCoverageFindings, err)
	}
	const id = "WSTG-INFO-01"
	for what, tc := range map[string]struct {
		row  CoverageRow
		want string
	}{
		"a note alone":        {CoverageRow{Test: id, Note: "x"}, id + ": a state is required"},
		"a finding alone":     {CoverageRow{Test: id, Findings: []string{"F-001"}}, id + ": a state is required"},
		"another state":       {CoverageRow{Test: id, State: "done"}, id + ": the state is tested, not-tested or not-applicable"},
		"a line break":        {CoverageRow{Test: id, State: "tested", Note: "a\nb"}, id + ": the note is one line, at most 500 characters"},
		"a long note":         {CoverageRow{Test: id, State: "tested", Note: long + "ä"}, id + ": the note is one line, at most 500 characters"},
		"no finding ID":       {CoverageRow{Test: id, State: "tested", Findings: []string{"F-001", "sqli"}}, id + `: "sqli" is no finding ID, such as F-001`},
		"a folder":            {CoverageRow{Test: id, State: "tested", Findings: []string{"F-001-sqli"}}, id + `: "F-001-sqli" is no finding ID, such as F-001`},
		"too many findings":   {CoverageRow{Test: id, State: "tested", Findings: many}, id + ": at most 50 findings"},
		"no test":             {CoverageRow{State: "tested"}, "tests row 2: a test is required"},
		"an unknown test":     {tested("WSTG-INFO-99"), `tests row 2: "WSTG-INFO-99" is no test of the WSTG 4.2`},
		"a test there before": {tested("WSTG-INFO-05"), "WSTG-INFO-05: the test is there twice"},
		"another chapter's":   {tested("WSTG-ATHN-01"), "WSTG-ATHN-01: not a test of this chapter"},
	} {
		if got, err := CleanCoverage("INFO", []CoverageRow{tested("WSTG-INFO-05"), tc.row}); got != nil || !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), "value: "+tc.want) {
			t.Errorf("%s: %+v %v", what, got, err)
		}
	}
	for _, chapter := range []string{"", "NOPE", "info", "WSTG-INFO"} {
		if _, err := CleanCoverage(chapter, nil); !errors.Is(err, ErrNotFound) {
			t.Errorf("chapter %q: %v", chapter, err)
		}
	}
}

func TestParseCoverage(t *testing.T) {
	for src, want := range map[string]Coverage{
		"":                {},
		"# nothing yet\n": {},
		"tests:\n":        {},
		"wstg: 4.2\ntests: [{test: WSTG-ATHN-01, state: tested, note: 2026-01-01, findings: [F-002]}, {test: WSTG-INFO-01, state: not-tested}, {test: WSTG-INFO-02}, null]\nother: 1\n": {WSTG: "4.2", Tests: []CoverageRow{
			{Test: "WSTG-INFO-01", State: "not-tested"}, {Test: "WSTG-ATHN-01", State: "tested", Note: "2026-01-01", Findings: []string{"F-002"}}}},
	} {
		got, err := ParseCoverage([]byte(src))
		if err != nil || got.WSTG != want.WSTG || !sameCoverage(got.Tests, want.Tests) || got.Others() != 0 {
			t.Errorf("%q: %+v %v", src, got, err)
		}
	}
	c, err := ParseCoverage([]byte("tests: [{test: WSTG-ATHN-01, state: tested}, {test: WSTG-INFO-01, state: tested}]\n"))
	if err != nil || !sameCoverage(c.Chapter("INFO"), []CoverageRow{tested("WSTG-INFO-01")}) || c.Chapter("CONF") != nil || c.Chapter("nope") != nil {
		t.Errorf("by chapter: %+v %v", c, err)
	}
	// two chapters without a row have one hash, any change of a row another
	hashes := map[string]bool{}
	for _, rows := range [][]CoverageRow{nil, {tested("WSTG-INFO-01")}, {{Test: "WSTG-INFO-01", State: "tested", Note: "F-001"}}, {{Test: "WSTG-INFO-01", State: "tested", Findings: []string{"F-001"}}},
		{{Test: "WSTG-INFO-01", State: "tested", Findings: []string{"F-001", "F-002"}}}, {tested("WSTG-INFO-01"), tested("WSTG-INFO-02")}} {
		hashes[CoverageHash(rows)] = true
	}
	if len(hashes) != 6 || CoverageHash(nil) == "" {
		t.Errorf("hashes %v", hashes)
	}
}

// What git may never keep is told apart from what a later commit repairs.
func TestCoverageProblems(t *testing.T) {
	const head = "wstg: \"4.2\"\ntests:\n"
	const row = "  - test: WSTG-INFO-01\n    state: tested\n"
	for src, want := range map[string]struct{ never, rest []string }{
		"":                {},
		"# nothing yet\n": {},
		"tests: []\n":     {},
		head + row + "    note: x\n    findings: [F-001]\n":          {},
		"wstg: 4.2\ntests:\n" + row:                                  {},
		"wstg: \"4.1\"\ntests:\n" + row:                              {},
		head + row + "    password: x\n":                             {[]string{`unknown key "password" (line 5)`}, nil},
		"password: x\n":                                              {[]string{`unknown key "password" (line 1)`}, nil},
		"state: x\n":                                                 {[]string{`unknown key "state" (line 1)`}, nil},
		head + row + "    findings: [{password: x}]\n":               {[]string{`unknown key "password" (line 5)`}, []string{"cannot parse: "}},
		head + row + "---\npassword: x\n":                            {[]string{"only one document is allowed (remove what follows ---)"}, nil},
		"# " + strings.Repeat("x", maxCoverageFile) + "\n":           {[]string{"the file is too large (at most 1 MB)"}, nil},
		head + "  - test: a\xff\n":                                   {[]string{"the file is not UTF-8 text"}, nil},
		"tests: [password: hunter2\n":                                {[]string{"not valid YAML: "}, nil},
		"tests: x\n":                                                 {nil, []string{"cannot parse: "}},
		"tests: []\ntests: []\n":                                     {nil, []string{"cannot parse: "}},
		"tests:\n" + row:                                             {nil, []string{`wstg: the release of the guide is required, such as "4.2"`}},
		"wstg: latest\n":                                             {nil, []string{`wstg: the release of the guide is required, such as "4.2"`}},
		head + "  - test: WSTG-INFO-01\n    note: x\n" + row:         {nil, []string{"WSTG-INFO-01: a state is required", "WSTG-INFO-01: the test is there twice"}},
		head + "  - state: tested\n  - test: X-1\n    state: done\n": {nil, []string{"tests row 1: a test is required", `tests row 2: "X-1" is no test of the WSTG 4.2`}},
	} {
		never, rest := CoverageProblems(nil, []byte(src))
		same := func(got, want string) bool {
			return got == want || strings.HasSuffix(want, ": ") && strings.HasPrefix(got, want) && !strings.Contains(got, "\n")
		}
		if !slices.EqualFunc(never, want.never, same) || !slices.EqualFunc(rest, want.rest, same) {
			t.Errorf("%.90q:\nnever %q\nrest  %q", src, never, rest)
		}
		// what a push may bring, the server reads
		if _, err := ParseCoverage([]byte(src)); len(never)+len(rest) == 0 && err != nil {
			t.Errorf("%.90q is accepted and does not load: %v", src, err)
		}
	}
	// a test of another release that the server's file has may stay
	old := []byte("wstg: \"3.0\"\ntests:\n  - {test: WSTG-OLD-01, state: tested}\n")
	next := string(old) + "  - {test: WSTG-INFO-01, state: tested}\n"
	if never, rest := CoverageProblems(old, []byte(next)); len(never)+len(rest) != 0 {
		t.Errorf("a test the file had: %q %q", never, rest)
	}
	if _, rest := CoverageProblems(old, []byte(next+"  - {test: WSTG-OLD-02, state: tested}\n")); !slices.Equal(rest, []string{`tests row 3: "WSTG-OLD-02" is no test of the WSTG 4.2`}) {
		t.Errorf("a new one: %q", rest)
	}
	if _, rest := CoverageProblems(old, []byte(next+"  - {test: WSTG-OLD-01, state: tested}\n")); !slices.Equal(rest, []string{"tests row 3: the test is there twice"}) {
		t.Errorf("the old one twice: %q", rest)
	}
}

func TestUpdateCoverage(t *testing.T) {
	s, dir := srcFixture(t)
	if err := s.AddMembers(eng, []string{"alice"}, uDora); err != nil {
		t.Fatal(err)
	}
	base := func(chapter string) string {
		t.Helper()
		c, err := s.Coverage(eng)
		if err != nil {
			t.Fatal(err)
		}
		return CoverageHash(c.Chapter(chapter))
	}
	none := base("INFO")
	n := commitCount(t, dir)
	if err := s.UpdateCoverage(eng, "INFO", []CoverageRow{{Test: "WSTG-INFO-01"}}, none, uAlice); err != nil || commitCount(t, dir) != n || coverageNow(t, dir) != "" {
		t.Fatalf("nothing set, without a file: %v", err)
	}
	saved := func(what, msg, want string) {
		t.Helper()
		if got := last(t, dir, "%an|%s"); got != "alice|"+msg {
			t.Fatalf("%s: commit %q", what, got)
		}
		if got := coverageNow(t, dir); got != want {
			t.Fatalf("%s:\n%s\nwant\n%s", what, got, want)
		}
	}
	// two people on two chapters, both from the same start
	athnBase := base("ATHN")
	athn := []CoverageRow{{Test: "WSTG-ATHN-02", State: "tested", Note: " default logins ", Findings: []string{"F-001", "F-002"}}}
	if err := s.UpdateCoverage(eng, "ATHN", athn, athnBase, uAlice); err != nil {
		t.Fatal(err)
	}
	const head = "wstg: \"4.2\"\ntests:\n"
	const athnRow = "    - test: WSTG-ATHN-02\n      state: tested\n      note: default logins\n      findings: [F-001, F-002]\n"
	saved("one chapter", "report: edit coverage of ATHN", head+athnRow)
	info := []CoverageRow{{Test: "WSTG-INFO-02", State: "not-tested"}, tested("WSTG-INFO-01")}
	if err := s.UpdateCoverage(eng, "INFO", info, none, uAlice); err != nil {
		t.Fatal(err)
	}
	const infoRows = "    - test: WSTG-INFO-01\n      state: tested\n    - test: WSTG-INFO-02\n      state: not-tested\n"
	saved("the other chapter", "report: edit coverage of INFO", head+infoRows+athnRow)

	n = commitCount(t, dir)
	if err := s.UpdateCoverage(eng, "INFO", info, base("INFO"), uAlice); err != nil || commitCount(t, dir) != n {
		t.Fatalf("the same rows again: %v", err)
	}
	one := []CoverageRow{tested("WSTG-INFO-01")}
	for what, tc := range map[string]struct {
		eng, chapter, base string
		rows               []CoverageRow
		want               error
	}{
		"stale":         {eng, "INFO", none, one, ErrConflict},
		"no base":       {eng, "INFO", "none", one, ErrConflict},
		"other's base":  {eng, "INFO", base("ATHN"), one, ErrConflict},
		"a bad row":     {eng, "INFO", base("INFO"), []CoverageRow{{Test: "WSTG-INFO-01", Note: "x"}}, ErrInvalidValue},
		"another's row": {eng, "INFO", base("INFO"), athn, ErrInvalidValue},
		"no chapter":    {eng, "NOPE", "", nil, ErrNotFound},
		"no engagement": {"nope", "INFO", "", one, ErrNotFound},
	} {
		if err := s.UpdateCoverage(tc.eng, tc.chapter, tc.rows, tc.base, uAlice); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := s.UpdateCoverage(eng, "INFO", one, base("INFO"), uLena); !errors.Is(err, ErrNotFound) {
		t.Errorf("not on the team: %v", err)
	}
	if got := coverageNow(t, dir); got != head+infoRows+athnRow || commitCount(t, dir) != n {
		t.Fatalf("a refused save wrote:\n%s", got)
	}

	if err := s.UpdateCoverage(eng, "ATHN", nil, base("ATHN"), uAlice); err != nil {
		t.Fatal(err)
	}
	saved("a chapter emptied", "report: edit coverage of ATHN", head+infoRows)
	if err := s.UpdateCoverage(eng, "INFO", nil, "", uAlice); err != nil {
		t.Fatal(err)
	}
	saved("nothing left", "report: edit coverage of INFO", "")
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateCoverage(eng, "INFO", one, none, uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("archived: %v", err)
	}
	if _, err := s.Coverage("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no engagement: %v", err)
	}
}

func TestUpdateCoverageSimple(t *testing.T) {
	s, dir, _ := simpleDraft(t)
	if err := s.UpdateCoverage(eng, "APIT", []CoverageRow{tested("WSTG-APIT-01")}, "", sBen); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%an|%s"); got != "ben|report: edit coverage of APIT" {
		t.Fatalf("commit %q", got)
	}
}

// Rows of a release YARS does not ship stay in the file, are given to nobody
// and counted in the log.
func TestCoverageOtherRelease(t *testing.T) {
	s, dir := withEngagement(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	commitCoverage(t, dir, "wstg: \"3.0\"\ntests:\n  - {test: WSTG-OLD-01, state: tested, note: marker7q}\n  - {test: WSTG-INFO-01, state: tested}\n")
	c, err := s.Coverage(eng)
	if err != nil || c.WSTG != "3.0" || !sameCoverage(c.Tests, []CoverageRow{tested("WSTG-INFO-01")}) || c.Others() != 1 {
		t.Fatalf("read %+v %v", c, err)
	}
	const msg = "coverage: tests of another release of the WSTG are not shown"
	if recs := out.With(msg); len(recs) != 1 || strings.Contains(out.Text(), "marker7q") || !strings.Contains(out.Text(), "tests=1") {
		t.Errorf("the log:\n%s", out.Text())
	}
	n := commitCount(t, dir)
	if err := s.UpdateCoverage(eng, "INFO", c.Chapter("INFO"), "", uDora); err != nil || commitCount(t, dir) != n {
		t.Fatalf("the same rows: %v", err)
	}
	if err := s.UpdateCoverage(eng, "INFO", nil, "", uDora); err != nil {
		t.Fatal(err)
	}
	const want = "wstg: \"4.2\"\ntests:\n    - test: WSTG-OLD-01\n      state: tested\n      note: marker7q\n"
	if got := coverageNow(t, dir); got != want {
		t.Fatalf("the file:\n%s\nwant\n%s", got, want)
	}
	// a clone that has this file can push a change of it
	if never, rest := CoverageProblems([]byte(want), []byte(want+"    - {test: WSTG-INFO-01, state: tested}\n")); len(never)+len(rest) != 0 {
		t.Errorf("pushed again: %q %q", never, rest)
	}
}

// The largest coverage that is saved can be read, with every sign escaped in
// the file.
func TestCoverageFileHoldsTheLargest(t *testing.T) {
	s, _ := withEngagement(t)
	var ids []string
	for i := range maxCoverageFindings {
		ids = append(ids, numberID(999999900+i))
	}
	var all []CoverageRow
	for _, c := range wstg.Chapters() {
		var rows []CoverageRow
		for _, x := range c.Tests {
			rows = append(rows, CoverageRow{x.ID, CoverageNotApplicable, strings.Repeat("\U0001F600", 500), ids})
		}
		if err := s.UpdateCoverage(eng, c.Key, rows, "", uDora); err != nil {
			t.Fatal(err)
		}
		all = append(all, rows...)
	}
	if c, err := s.Coverage(eng); err != nil || !sameCoverage(c.Tests, all) {
		t.Fatalf("%d rows, %v", len(c.Tests), err)
	}
}

// A save rewrites the list: what stands around it stays, and a file that it
// cannot rewrite is left as it is.
func TestUpdateCoverageKeepsTheFile(t *testing.T) {
	s, dir := withEngagement(t)
	commitCoverage(t, dir, "# agreed on the call\nwstg: 4.2 # as sold\n\ntests:\n- {test: WSTG-INFO-01, state: tested}\n# the end\n")
	if err := s.UpdateCoverage(eng, "INFO", []CoverageRow{tested("WSTG-INFO-02")}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if got, want := coverageNow(t, dir), "# agreed on the call\nwstg: 4.2 # as sold\n\ntests:\n    - test: WSTG-INFO-02\n      state: tested\n# the end\n"; got != want {
		t.Fatalf("the file:\n%s\nwant\n%s", got, want)
	}
	for _, text := range []string{"{wstg: 4.2, tests: [{test: WSTG-INFO-01, state: tested}]}\n", "wstg: 4.2\ntests:\n- {test: WSTG-INFO-01, state: tested}\n# and\n- {test: WSTG-INFO-02, state: tested}\n"} {
		commitCoverage(t, dir, text)
		n := commitCount(t, dir)
		err := s.UpdateCoverage(eng, "ATHN", []CoverageRow{tested("WSTG-ATHN-01")}, "", uDora)
		if !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": report/coverage.yaml has a comment at the first column inside the list, or is not written one key per line, each at the first column; change it on the server") {
			t.Errorf("%q: %v", text, err)
		}
		if got := coverageNow(t, dir); got != text || commitCount(t, dir) != n {
			t.Errorf("a refused save wrote:\n%s", got)
		}
	}
}

// A file that does not load is one error, which holds no word of it, and is
// never written over.
func TestCoverageFileBroken(t *testing.T) {
	s, dir := withEngagement(t)
	for _, text := range []string{"tests: [marker7q\n", "tests: marker7q\n", "- marker7q\n", "# marker7q" + strings.Repeat("x", maxCoverageFile),
		"tests:\n  - {test: WSTG-INFO-01, state: marker7q}\n", "tests:\n  - {test: WSTG-INFO-01, note: marker7q}\n",
		"tests:\n  - {test: WSTG-INFO-01, state: tested}\n  - {test: WSTG-INFO-01, state: tested, note: marker7q}\n"} {
		commitCoverage(t, dir, text)
		c, err := s.Coverage(eng)
		if !errors.Is(err, ErrCoverageFile) || strings.Contains(err.Error(), "marker7q") || c.Tests != nil {
			t.Errorf("%.60q read: %+v %v", text, c, err)
		}
		if err := s.UpdateCoverage(eng, "INFO", nil, "", uDora); !errors.Is(err, ErrCoverageFile) || strings.Contains(err.Error(), "marker7q") {
			t.Errorf("%.60q saved: %v", text, err)
		}
		if coverageNow(t, dir) != text {
			t.Errorf("%.60q was written over", text)
		}
	}
}

func TestRetestTakesNoCoverage(t *testing.T) {
	s, dir := srcFixture(t)
	if err := s.UpdateCoverage(eng, "INFO", []CoverageRow{tested("WSTG-INFO-01")}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if c, err := s.Coverage("rt"); err != nil || c.Tests != nil {
		t.Fatalf("the retest has %+v %v", c, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", "rt", "report", "coverage.yaml")); !os.IsNotExist(err) {
		t.Fatalf("the retest has the file: %v", err)
	}
}
