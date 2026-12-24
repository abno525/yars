package mcp

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// setTests is the arguments of an update of the chapter INFO, plus the given
// ones.
func setTests(tests string, kv ...string) map[string]any {
	return acme(append([]string{"chapter", "INFO", "tests", tests}, kv...)...)
}

// infoRows are the rows of the chapter INFO as they are saved.
func (f *fx) infoRows() []store.CoverageRow {
	f.t.Helper()
	c, err := f.s.Store.Coverage("acme")
	if err != nil {
		f.t.Fatal(err)
	}
	return c.Chapter("INFO")
}

// saved checks the rows of the chapter INFO.
func (f *fx) saved(what string, want ...store.CoverageRow) {
	f.t.Helper()
	if got := f.infoRows(); !slices.EqualFunc(got, want, store.CoverageRow.Equal) {
		f.t.Errorf("%s: %+v, want %+v", what, got, want)
	}
}

// update_coverage changes the named tests, and of each only what the call
// says; the chapter's other tests stay. The answer's base is the chapter's.
func TestUpdateCoverageTool(t *testing.T) {
	f := newFx(t)
	one := store.CoverageRow{Test: "WSTG-INFO-01", State: "tested", Note: "search engines", Findings: []string{"F-001"}}
	two := store.CoverageRow{Test: "WSTG-INFO-02", State: "not-tested"}
	f.covered("INFO", one, two)
	base := f.coverage(bob, "chapter", "INFO")[0].Base

	m := object(t, "update", f.ok(bob, "update_coverage", setTests(`[{"test":"WSTG-INFO-03","state":"tested","findings":["F-001","F-002"],"note":" by hand "}]`, "base", base)))
	three := store.CoverageRow{Test: "WSTG-INFO-03", State: "tested", Note: "by hand", Findings: []string{"F-001", "F-002"}}
	f.saved("a new test", one, two, three)
	if got := f.lastCommit(); got != "bob|report: edit coverage of INFO" {
		t.Errorf("commit %q", got)
	}
	if now := f.coverage(bob, "chapter", "INFO")[0].Base; m["base"] != now || !strings.HasPrefix(m["message"].(string), "updated INFO") {
		t.Errorf("answered %v, the base is %s", m, now)
	}

	// what is left out stays, and an empty value clears
	f.ok(bob, "update_coverage", setTests(`[{"test":"WSTG-INFO-01","state":"not-tested"},{"test":"WSTG-INFO-03","note":"","findings":[]}]`, "base", m["base"].(string)))
	one.State, three.Note, three.Findings = "not-tested", "", nil
	f.saved("parts of two tests", one, two, three)

	// an empty state takes all that is said of the test away
	f.ok(alice, "update_coverage", setTests(`[{"test":"WSTG-INFO-01","state":""}]`))
	f.saved("a test without a state", two, three)

	// another chapter is another base
	f.covered("ATHN", store.CoverageRow{Test: "WSTG-ATHN-01", State: "tested"})
	f.ok(bob, "update_coverage", setTests(`[{"test":"WSTG-INFO-02","state":"tested"}]`, "base", f.coverage(bob, "chapter", "INFO")[0].Base))

	head := f.lastCommit()
	f.ok(alice, "update_coverage", setTests(`[{"test":"WSTG-INFO-02","state":"tested"}]`))
	if got := f.lastCommit(); got != head {
		t.Errorf("rows that are there already made the commit %q", got)
	}
}

// A refused call changes nothing.
func TestUpdateCoverageRefused(t *testing.T) {
	f := newFx(t)
	was := store.CoverageRow{Test: "WSTG-INFO-01", State: "tested", Note: "kept"}
	f.covered("INFO", was)
	head := f.lastCommit()
	const row = `[{"test":"WSTG-INFO-02","state":"tested"}]`
	for _, c := range []struct {
		what       string
		args       map[string]any
		code, says string
	}{
		{"a stale base", setTests(row, "base", store.CoverageHash(nil)), "conflict", "the chapter changed since you read it; read_coverage again and retry"},
		{"an unknown chapter", setTests(row, "chapter", "XSS"), "invalid", `unknown chapter "XSS"; valid chapters: INFO, `},
		{"a blank chapter", setTests(row, "chapter", " "), "invalid", `missing argument "chapter"`},
		{"no tests", setTests(`[]`), "invalid", "tests names no test"},
		{"null", setTests(`null`), "invalid", "tests names no test"},
		{"no list", setTests(`{"test":"WSTG-INFO-02"}`), "invalid", "tests must be a JSON list of {test, state, note, findings}: "},
		{"no JSON", setTests(`tested`), "invalid", "tests must be a JSON list of {test, state, note, findings}: "},
		{"two lists", setTests(row + row), "invalid", "tests must be a JSON list of {test, state, note, findings}: "},
		{"an unknown key", setTests(`[{"test":"WSTG-INFO-02","state":"tested","notes":"x"}]`), "invalid", `unknown field "notes"`},
		{"a null", setTests(`[{"test":"WSTG-INFO-01","note":null}]`), "invalid", "null"},
		{"a test of another chapter", setTests(`[{"test":"WSTG-ATHN-01","state":"tested"}]`), "invalid", `"WSTG-ATHN-01" is no test of the chapter INFO`},
		{"no such test", setTests(`[{"test":"WSTG-INFO-99","state":""}]`), "invalid", `"WSTG-INFO-99" is no test of the chapter INFO`},
		{"no test", setTests(`[null]`), "invalid", `"" is no test of the chapter INFO`},
		{"a test alone", setTests(`[{"test":"WSTG-INFO-02"}]`), "invalid", "WSTG-INFO-02: give a state, a note or findings"},
		{"a test twice", setTests(`[{"test":"WSTG-INFO-02","state":"tested"},{"test":"WSTG-INFO-02","state":""}]`), "invalid", "WSTG-INFO-02: the test is there twice"},
		{"a state that is none", setTests(`[{"test":"WSTG-INFO-02","state":"done"}]`), "invalid", "WSTG-INFO-02: the state is tested, not-tested or not-applicable"},
		{"a note without a state", setTests(`[{"test":"WSTG-INFO-02","note":"x"}]`), "invalid", "WSTG-INFO-02: a state is required"},
		{"a finding that is no ID", setTests(`[{"test":"WSTG-INFO-01","findings":["SQLi"]}]`), "invalid", `"SQLi" is no finding ID, such as F-001`},
	} {
		text, isErr := f.call(bob, "update_coverage", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	f.saved("after the refusals", was)
	if got := f.lastCommit(); got != head {
		t.Errorf("a refused call made the commit %q", got)
	}

	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	for _, a := range []map[string]any{setTests(row), setTests(row, "base", store.CoverageHash(nil))} {
		text, isErr := f.call(bob, "update_coverage", a)
		refused(t, "archived", text, isErr, "archived", "archived")
	}
	f.saved("archived", was)
}

// A file that does not load is not written over.
func TestUpdateCoverageBroken(t *testing.T) {
	f := newFx(t)
	f.covered("INFO", store.CoverageRow{Test: "WSTG-INFO-01", State: "tested"})
	f.breakCoverage()
	text, isErr := f.call(bob, "update_coverage", setTests(`[{"test":"WSTG-INFO-02","state":"tested"}]`))
	refused(t, "a broken file", text, isErr, "invalid", "report/coverage.yaml does not load; change it with git")
	if strings.Contains(text, "marker7q") {
		t.Errorf("the file's words: %s", text)
	}
}

// Calls without a base at the same time keep each other's tests.
func TestUpdateCoverageAtOnce(t *testing.T) {
	f := newFx(t)
	ids := []string{"WSTG-INFO-01", "WSTG-INFO-02", "WSTG-INFO-03", "WSTG-INFO-04"}
	var wg sync.WaitGroup
	errs := make([]error, len(ids))
	for i, id := range ids {
		wg.Go(func() {
			_, errs[i] = updateCoverage(f.s, t.Context(), alice, setTests(`[{"test":"`+id+`","state":"tested"}]`))
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("%s: %v", ids[i], err)
		}
	}
	if got := f.infoRows(); len(got) != len(ids) {
		t.Errorf("saved %+v", got)
	}
}

func TestUpdateCoverageAccess(t *testing.T) {
	f := newFx(t)
	f.outsiders("update_coverage", func(eng string) map[string]any {
		return setTests(`[{"test":"WSTG-INFO-01","state":"tested"}]`, "engagement", eng)
	})
	tok := func(scopes ...string) db.TokenInfo { return db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: scopes} }
	args := setTests(`[{"test":"WSTG-INFO-02","state":"tested"}]`)
	text, isErr := f.callTok(bob, tok("read", "comment"), "update_coverage", args)
	refused(t, "a token without edit", text, isErr, "not_allowed", "this token may not edit findings")
	if text, isErr := f.callTok(bob, tok("edit"), "update_coverage", args); isErr {
		t.Fatal(text)
	}
	if got := f.trailer(); got != "token #7" {
		t.Errorf("trailer %q", got)
	}
	if got := f.auditRows()[0]; got != "bob mcp.update_coverage acme token #7" {
		t.Errorf("audit row %q", got)
	}
}

// update_coverage works on a clone, and in the simple workflow.
func TestUpdateCoverageOnCloneAndSimple(t *testing.T) {
	for name, f := range map[string]*fx{"clone": cloneOf(t, newFx(t)), "simple": newSimpleFx(t)} {
		u := f.member()
		f.ok(u, "update_coverage", setTests(`[{"test":"WSTG-INFO-01","state":"not-applicable"}]`))
		if got := f.lastCommit(); got != u.Username+"|report: edit coverage of INFO" {
			t.Errorf("%s: commit %q", name, got)
		}
		f.saved(name, store.CoverageRow{Test: "WSTG-INFO-01", State: "not-applicable"})
	}
}
