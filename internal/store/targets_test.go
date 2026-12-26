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

func scopeFile(dir string) string {
	return filepath.Join(dir, "engagements", eng, "report", "scope.yaml")
}

// scopeNow is the test engagement's report/scope.yaml, "" without one.
func scopeNow(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(scopeFile(dir))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// commitScope puts text there with a commit made on the server.
func commitScope(t *testing.T, dir, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(scopeFile(dir)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scopeFile(dir), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Join(dir, "engagements", eng), "add", "report/scope.yaml")
	git(t, filepath.Join(dir, "engagements", eng), "commit", "-qm", "by hand")
}

func rowsOf(targets ...string) []ScopeTarget {
	var out []ScopeTarget
	for _, v := range targets {
		out = append(out, ScopeTarget{Target: v})
	}
	return out
}

func TestCleanTargets(t *testing.T) {
	long := strings.Repeat("ä", 500)
	got, err := CleanTargets([]ScopeTarget{{" https://app.example ", "\tprod\u202euction "}, {}, {" ", "\u200e"}, {"a\tb", ""}, {long, long}, {"twice", ""}, {"twice", ""}})
	if want := []ScopeTarget{{"https://app.example", "production"}, {"a\tb", ""}, {long, long}, {"twice", ""}, {"twice", ""}}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("%q %v", got, err)
	}
	const oneLine = "row 2: one line, at most 500 characters"
	for what, tc := range map[string]struct {
		row  ScopeTarget
		want string
	}{
		"a note alone":           {ScopeTarget{"", "production"}, "row 2: a target is required"},
		"a line break":           {ScopeTarget{"a\nb", ""}, oneLine},
		"a control character":    {ScopeTarget{"a", "b\x07c"}, oneLine},
		"a line separator":       {ScopeTarget{"a\u2028b", ""}, oneLine},
		"a paragraph separator":  {ScopeTarget{"a", "b\u2029c"}, oneLine},
		"a target of 501 signs":  {ScopeTarget{long + "ä", ""}, oneLine},
		"a note of 501 signs":    {ScopeTarget{"a", long + "ä"}, oneLine},
		"a control and no other": {ScopeTarget{"", "\x07"}, oneLine},
	} {
		if got, err := CleanTargets([]ScopeTarget{{"a", ""}, tc.row}); got != nil || !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": "+tc.want) {
			t.Errorf("%s: %q %v", what, got, err)
		}
	}
	many := make([]ScopeTarget, MaxTargets)
	for i := range many {
		many[i].Target = "h" + strconv.Itoa(i)
	}
	if got, err := CleanTargets(append(many, ScopeTarget{})); err != nil || len(got) != MaxTargets {
		t.Errorf("%d rows: %d %v", MaxTargets, len(got), err)
	}
	if _, err := CleanTargets(append(many, ScopeTarget{Target: "x"})); err == nil || !strings.HasSuffix(err.Error(), ": at most 500 rows") {
		t.Errorf("a row more: %v", err)
	}
	for i := range many {
		many[i] = ScopeTarget{long, long}
	}
	if _, err := CleanTargets(many); err == nil || !strings.HasSuffix(err.Error(), ": the list is too large") {
		t.Errorf("a large list: %v", err)
	}
}

func TestParseScope(t *testing.T) {
	for src, want := range map[string]Scope{
		"":                {},
		"# nothing yet\n": {},
		"targets:\n":      {},
		"targets: []\nout_of_scope:\n  - target: 10.0.0.1\n":                   {OutOfScope: rowsOf("10.0.0.1")},
		"targets:\n  - {target: 8080, note: 2026-01-01}\n":                     {Targets: []ScopeTarget{{"8080", "2026-01-01"}}},
		"targets:\n- target: \"a\\u202Eb \"\n- target:\n- note: x\nother: 1\n": {Targets: []ScopeTarget{{"ab", ""}, {"", "x"}}},
	} {
		got, err := ParseScope([]byte(src))
		if err != nil || !slices.Equal(got.Targets, want.Targets) || !slices.Equal(got.OutOfScope, want.OutOfScope) {
			t.Errorf("%q: %+v %v", src, got, err)
		}
	}
}

// What git may never keep is told apart from what a later commit repairs.
func TestScopeProblems(t *testing.T) {
	large := "# " + strings.Repeat("x", maxScopeFile) + "\n"
	many := "targets:\n" + strings.Repeat("  - target: a\n", MaxTargets+1)
	for src, want := range map[string]struct{ never, rest []string }{
		"":                 {},
		"# nothing yet\n":  {},
		"targets:\n":       {},
		"targets: []\n---": {[]string{"only one document is allowed (remove what follows ---)"}, nil},
		"targets:\n  - target: a\n    note: b\nout_of_scope:\n  - target: c\n": {},
		"targets:\n  - target: a\n    password: x\n":                           {[]string{`unknown key "password" (line 3)`}, nil},
		"password: x\n":              {[]string{`unknown key "password" (line 1)`}, nil},
		"note: x\n":                  {[]string{`unknown key "note" (line 1)`}, nil},
		"targets:\n  - targets: x\n": {[]string{`unknown key "targets" (line 2)`}, nil},
		"targets:\n  - target: a\n---\npassword: x\n": {[]string{"only one document is allowed (remove what follows ---)"}, nil},
		"targets:\n  - target: a\n---\n[x\n":          {[]string{"only one document is allowed (remove what follows ---)"}, nil},
		"targets:\n  - target: {password: x}\n":       {[]string{`unknown key "password" (line 2)`}, []string{"cannot parse: "}},
		"targets: {password: x}\n":                    {[]string{`unknown key "password" (line 1)`}, []string{"cannot parse: "}},
		"- password: x\n":                             {[]string{`unknown key "password" (line 1)`}, []string{"cannot parse: "}},
		"? [password, x]\n: y\n":                      {[]string{`unknown key "" (line 1)`}, []string{"cannot parse: "}},
		large:                                         {[]string{"the file is too large (at most 4 MB)"}, nil},
		"targets:\n  - target: a\xff\n":               {[]string{"the file is not UTF-8 text"}, nil},
		"targets: x\n":                                {nil, []string{"cannot parse: "}},
		"targets:\n  - x\n":                           {nil, []string{"cannot parse: "}},
		"targets: []\ntargets: []\n":                  {nil, []string{"cannot parse: "}},
		// no YAML: whatever its keys are, nobody can tell
		"targets: [x\n":              {[]string{"not valid YAML: "}, nil},
		"targets: [x\npassword: y\n": {[]string{"not valid YAML: "}, nil},
		"targets: [{\"target\":\"a\",\"password\":\"hunter2\"}\n":     {[]string{"not valid YAML: "}, nil},
		"targets: [password: hunter2\n":                               {[]string{"not valid YAML: "}, nil},
		"targets: []\n? password\n: hunter2\nout_of_scope: [\n":       {[]string{"not valid YAML: "}, nil},
		"targets: []\n\"pass\\x77ord\": hunter2\nout_of_scope: [\n":   {[]string{"not valid YAML: "}, nil},
		"targets:\n  - target: a: b\n---\nhunter2\n":                  {[]string{"not valid YAML: "}, nil},
		"\ufefftargets:\n  - target: a: b\n":                          {[]string{"not valid YAML: "}, nil},
		"\ufefftargets:\n  - target: a\n":                             {},
		"targets:\n  - target: a: b\n    note: |\n      Contact: x\n": {[]string{"not valid YAML: "}, nil},
		many: {nil, []string{"targets: at most 500 rows"}},
		"targets:\n  - target: a\n  - note: b\n  - target: \"c\\nd\"\nout_of_scope:\n  - note: e\n": {nil, []string{
			"targets row 2: a target is required", "targets row 3: one line, at most 500 characters", "out_of_scope row 1: a target is required"}},
	} {
		never, rest := ScopeProblems([]byte(src))
		same := func(got, want string) bool {
			return got == want || strings.HasSuffix(want, ": ") && strings.HasPrefix(got, want) && !strings.Contains(got, "\n")
		}
		if !slices.EqualFunc(never, want.never, same) || !slices.EqualFunc(rest, want.rest, same) {
			t.Errorf("%.90q:\nnever %q\nrest  %q", src, never, rest)
		}
	}
}

func TestUpdateTargets(t *testing.T) {
	s, dir := srcFixture(t)
	if err := s.AddMembers(eng, []string{"alice"}, uDora); err != nil {
		t.Fatal(err)
	}
	base := func(list string) string {
		t.Helper()
		sc, err := s.Scope(eng)
		if err != nil {
			t.Fatal(err)
		}
		return TargetsHash(sc.List(list))
	}
	none := base(TargetsIn)
	n := commitCount(t, dir)
	if err := s.UpdateTargets(eng, TargetsIn, []ScopeTarget{{}}, none, uAlice); err != nil || commitCount(t, dir) != n || scopeNow(t, dir) != "" {
		t.Fatalf("an empty list without a file: %v", err)
	}
	outBase := base(TargetsOut)
	saved := func(what, msg, want string) {
		t.Helper()
		if got := last(t, dir, "%an|%s"); got != "alice|"+msg {
			t.Fatalf("%s: commit %q", what, got)
		}
		if got := scopeNow(t, dir); got != want {
			t.Fatalf("%s:\n%s\nwant\n%s", what, got, want)
		}
	}
	in := []ScopeTarget{{" https://app.example ", "production"}, {}, {"10.0.0.0/8", ""}}
	if err := s.UpdateTargets(eng, TargetsIn, in, none, uAlice); err != nil {
		t.Fatal(err)
	}
	const targets = "targets:\n    - target: https://app.example\n      note: production\n    - target: 10.0.0.0/8\n"
	saved("targets", "report: edit targets", targets)
	// its base is of that list alone: a save of the other one is in no way
	if err := s.UpdateTargets(eng, TargetsOut, rowsOf("mail.example"), outBase, uAlice); err != nil {
		t.Fatal(err)
	}
	const out = "out_of_scope:\n    - target: mail.example\n"
	saved("out of scope", "report: edit out of scope", targets+out)
	n = commitCount(t, dir)
	if err := s.UpdateTargets(eng, TargetsIn, in, base(TargetsIn), uAlice); err != nil || commitCount(t, dir) != n {
		t.Fatalf("the same rows again: %v", err)
	}
	for what, tc := range map[string]struct {
		eng, list, base string
		rows            []ScopeTarget
		want            error
	}{
		"stale":         {eng, TargetsIn, none, rowsOf("x"), ErrConflict},
		"no base":       {eng, TargetsIn, "none", rowsOf("x"), ErrConflict},
		"other's base":  {eng, TargetsIn, base(TargetsOut), rowsOf("x"), ErrConflict},
		"a bad row":     {eng, TargetsIn, base(TargetsIn), []ScopeTarget{{Note: "x"}}, ErrInvalidValue},
		"another list":  {eng, "targets", "", rowsOf("x"), ErrNotFound},
		"no engagement": {"nope", TargetsIn, "", rowsOf("x"), ErrNotFound},
	} {
		if err := s.UpdateTargets(tc.eng, tc.list, tc.rows, tc.base, uAlice); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := s.UpdateTargets(eng, TargetsIn, rowsOf("x"), base(TargetsIn), uLena); !errors.Is(err, ErrNotFound) {
		t.Errorf("not on the team: %v", err)
	}
	if got := scopeNow(t, dir); got != targets+out || commitCount(t, dir) != n {
		t.Fatalf("a refused save wrote:\n%s", got)
	}

	if err := s.UpdateTargets(eng, TargetsIn, nil, base(TargetsIn), uAlice); err != nil {
		t.Fatal(err)
	}
	saved("no targets", "report: edit targets", out)
	if err := s.UpdateTargets(eng, TargetsOut, nil, "", uAlice); err != nil {
		t.Fatal(err)
	}
	saved("nothing left", "report: edit out of scope", "")
	if _, err := os.Stat(scopeFile(dir)); err != nil {
		t.Errorf("the empty file: %v", err)
	}
	if sc, err := s.Scope(eng); err != nil || sc.Targets != nil || sc.OutOfScope != nil {
		t.Errorf("read back %+v %v", sc, err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTargets(eng, TargetsIn, in, none, uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("archived: %v", err)
	}
	if _, err := s.Scope("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no engagement: %v", err)
	}
}

func TestUpdateTargetsSimple(t *testing.T) {
	s, dir, _ := simpleDraft(t)
	if err := s.UpdateTargets(eng, TargetsIn, rowsOf("app.example"), "", sBen); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%an|%s"); got != "ben|report: edit targets" {
		t.Fatalf("commit %q", got)
	}
}

// The largest list that is saved can be read, with every sign escaped in the
// file, and both lists together.
func TestScopeFileHoldsTheLargestLists(t *testing.T) {
	s, _ := withEngagement(t)
	rows := make([]ScopeTarget, MaxTargets)
	for i := range rows {
		rows[i] = ScopeTarget{strings.Repeat("\U0001F600", 130), strings.Repeat("\U0001F600", 130)}
	}
	for _, list := range []string{TargetsIn, TargetsOut} {
		if err := s.UpdateTargets(eng, list, rows, "", uDora); err != nil {
			t.Fatal(err)
		}
	}
	if sc, err := s.Scope(eng); err != nil || !slices.Equal(sc.Targets, rows) || !slices.Equal(sc.OutOfScope, rows) {
		t.Fatalf("%d and %d rows, %v", len(sc.Targets), len(sc.OutOfScope), err)
	}
}

// A save rewrites its own list: the rest of a file written by hand stays.
func TestUpdateTargetsKeepsTheFile(t *testing.T) {
	s, dir := withEngagement(t)
	commitScope(t, dir, "# agreed on the call\nout_of_scope: # not these\n  - {target: mail.example}\n\ntargets:\n- target: a\n")
	if err := s.UpdateTargets(eng, TargetsIn, rowsOf("b"), "", uDora); err != nil {
		t.Fatal(err)
	}
	const want = "# agreed on the call\nout_of_scope: # not these\n  - {target: mail.example}\n\ntargets:\n    - target: b\n"
	if got := scopeNow(t, dir); got != want {
		t.Fatalf("the file:\n%s\nwant\n%s", got, want)
	}
	for _, text := range []string{"{targets: [{target: a}]}\n", "targets:\n- target: a\n# and\n- target: c\n", "targets:\n- target: a\n---\nx: 1\n"} {
		commitScope(t, dir, text)
		n := commitCount(t, dir)
		err := s.UpdateTargets(eng, TargetsOut, rowsOf("b"), "", uDora)
		if strings.Contains(text, "# and") { // the comment is in the way of its own list only
			if err != nil {
				t.Fatalf("%q, the other list: %v", text, err)
			}
			n, text = n+1, scopeNow(t, dir)
			err = s.UpdateTargets(eng, TargetsIn, rowsOf("b"), "", uDora)
		}
		if !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": report/scope.yaml has a comment at the first column inside the list, or is not written one key per line, each at the first column; change it on the server") {
			t.Errorf("%q: %v", text, err)
		}
		if got := scopeNow(t, dir); got != text || commitCount(t, dir) != n {
			t.Errorf("a refused save wrote:\n%s", got)
		}
	}
}

// A file that does not load is one error, which holds no word of it, and is
// never written over.
func TestScopeFileBroken(t *testing.T) {
	s, dir := withEngagement(t)
	for _, text := range []string{"targets: [marker7q\n", "targets: marker7q\n", "- marker7q\n", "targets:\n  - marker7q\n", "# marker7q" + strings.Repeat("x", maxScopeFile)} {
		commitScope(t, dir, text)
		sc, err := s.Scope(eng)
		if !errors.Is(err, ErrScopeFile) || strings.Contains(err.Error(), "marker7q") || sc.Targets != nil || sc.OutOfScope != nil {
			t.Errorf("%.30q read: %+v %v", text, sc, err)
		}
		if err := s.UpdateTargets(eng, TargetsIn, rowsOf("b"), "", uDora); !errors.Is(err, ErrScopeFile) || strings.Contains(err.Error(), "marker7q") {
			t.Errorf("%.30q saved: %v", text, err)
		}
		if scopeNow(t, dir) != text {
			t.Errorf("%.30q was written over", text)
		}
	}
}

func TestRetestTakesNoTargets(t *testing.T) {
	s, dir := srcFixture(t)
	if err := s.UpdateTargets(eng, TargetsIn, rowsOf("app.example"), "", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if sc, err := s.Scope("rt"); err != nil || sc.Targets != nil {
		t.Fatalf("the retest has %+v %v", sc, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", "rt", "report", "scope.yaml")); !os.IsNotExist(err) {
		t.Fatalf("the retest has the file: %v", err)
	}
}
