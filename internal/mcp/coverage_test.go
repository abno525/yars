package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/wstg"
)

// coverageTest is a test of read_coverage as it is sent.
type coverageTest struct {
	Test, Name, State string
	Findings          []string
	Untrusted         struct{ Note string }
}

// coverageChapter is a chapter of read_coverage as it is sent.
type coverageChapter struct {
	Chapter, Name, Base string
	Tests               []coverageTest
}

// coverage is read_coverage's chapters as u gets them.
func (f *fx) coverage(u config.User, kv ...string) []coverageChapter {
	f.t.Helper()
	text, isErr := f.wire(u, "read_coverage", acme(kv...))
	var out struct{ Chapters []coverageChapter }
	if err := json.Unmarshal([]byte(text), &out); isErr || err != nil {
		f.t.Fatalf("read_coverage: %v %s", err, text)
	}
	return out.Chapters
}

// covered saves rows as the chapter of the test engagement's coverage.
func (f *fx) covered(chapter string, rows ...store.CoverageRow) {
	f.t.Helper()
	if err := f.s.Store.UpdateCoverage("acme", chapter, rows, "", f.member()); err != nil {
		f.t.Fatal(err)
	}
}

// member is an account on the test engagement's team.
func (f *fx) member() config.User {
	if f.s.flow().Simple {
		return ben
	}
	return alice
}

// outsiders checks that tool, called with a, tells nobody of an engagement they
// cannot open: an account that is not on the team gets the answer of an
// engagement that is not there, and so does a token limited to another one.
func (f *fx) outsiders(tool string, a func(eng string) map[string]any) {
	f.t.Helper()
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, dora.GitAuthor()); err != nil {
		f.t.Fatal(err)
	}
	there, isErr := f.call(pen2, tool, a("beta"))
	refused(f.t, tool+" of another team", there, isErr, "not_found", "not found")
	if gone, _ := f.call(pen2, tool, a("nope")); gone != there {
		f.t.Errorf("%s tells an engagement from none: %s, %s", tool, there, gone)
	}
	only := db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}, Engagements: []string{"acme"}}
	there, isErr = f.callTok(dora, only, tool, a("beta"))
	refused(f.t, tool+" with a limited token", there, isErr, "not_allowed", "this token is not valid for engagement beta")
	if gone, _ := f.callTok(dora, only, tool, a("nope")); strings.ReplaceAll(gone, "nope", "beta") != there {
		f.t.Errorf("%s with a limited token tells an engagement from none: %s, %s", tool, there, gone)
	}
	if text, isErr := f.callTok(dora, only, tool, a("acme")); isErr {
		f.t.Errorf("%s with a limited token on its own engagement: %s", tool, text)
	}
}

// read_coverage gives every test of the guide by chapter, one without a state
// too, and each chapter's base. A note is under untrusted only.
func TestReadCoverage(t *testing.T) {
	f := newFx(t)
	info := []store.CoverageRow{{Test: "WSTG-INFO-02", State: "tested", Note: planted, Findings: []string{"F-001", "F-009"}}}
	f.covered("INFO", info...)
	all := f.coverage(bob)
	if len(all) != len(wstg.Chapters()) {
		t.Fatalf("%d chapters", len(all))
	}
	for i, ch := range wstg.Chapters() {
		got := all[i]
		base := store.CoverageHash(nil)
		if ch.Key == "INFO" {
			base = store.CoverageHash(info)
		}
		if got.Chapter != ch.Key || got.Name != ch.Name || got.Base != base || len(got.Tests) != len(ch.Tests) {
			t.Fatalf("chapter %s: %+v", ch.Key, got)
		}
		for k, x := range got.Tests {
			if x.Test != ch.Tests[k].ID || x.Name != ch.Tests[k].Name || (x.State != "") != (x.Test == "WSTG-INFO-02") {
				t.Errorf("test %s: %+v", ch.Tests[k].ID, x)
			}
		}
	}
	set := func(chs []coverageChapter) coverageTest {
		return chs[slices.IndexFunc(chs, func(c coverageChapter) bool { return c.Chapter == "INFO" })].Tests[1]
	}
	if x := set(all); x.State != "tested" || !slices.Equal(x.Findings, []string{"F-001", "F-009"}) || x.Untrusted.Note != planted {
		t.Errorf("the set test: %+v", x)
	}

	text, _ := f.wire(bob, "read_coverage", acme())
	if m := object(t, "read_coverage", text); m["guide"] != wstg.Credit {
		t.Errorf("the guide: %v", m["guide"])
	}
	if !strings.Contains(text, `{"test":"WSTG-INFO-01","name":"`+wstg.Chapters()[0].Tests[0].Name+`","state":""}`) {
		t.Errorf("a test without a state: %.600s", text)
	}
	if b, _ := json.Marshal(withoutUntrusted(object(t, "read_coverage", text))); strings.Contains(string(b), planted) {
		t.Errorf("a note is outside untrusted: %s", b)
	}

	if one := f.coverage(bob, "chapter", "INFO"); len(one) != 1 || one[0].Chapter != "INFO" || set(one).State != "tested" {
		t.Errorf("one chapter: %+v", one)
	}
	text, isErr := f.call(bob, "read_coverage", acme("chapter", "XSS"))
	refused(t, "an unknown chapter", text, isErr, "invalid", `unknown chapter "XSS"; valid chapters: INFO, `)

	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	if got := f.coverage(bob, "chapter", "INFO"); set(got).State != "tested" {
		t.Errorf("archived: %+v", got)
	}
}

// A file that does not load is said so, without a word of it and without the
// tests, which would read as if none had a state.
func TestReadCoverageBroken(t *testing.T) {
	f := newFx(t)
	f.covered("INFO", store.CoverageRow{Test: "WSTG-INFO-01", State: "tested"})
	f.breakCoverage()
	text, isErr := f.wire(bob, "read_coverage", acme())
	if m := object(t, "read_coverage", text); isErr || m["problem"] != "report/coverage.yaml does not load; change it with git" ||
		len(m["chapters"].([]any)) != 0 || strings.Contains(text, "marker7q") {
		t.Errorf("a broken file: %s", text)
	}
}

// breakCoverage leaves the test engagement a coverage file that does not load.
func (f *fx) breakCoverage() {
	f.t.Helper()
	file := filepath.Join(f.dir, "engagements", "acme", "report", "coverage.yaml")
	if err := os.WriteFile(file, []byte("tests: marker7q\n"), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func TestReadCoverageAccess(t *testing.T) {
	f := newFx(t)
	f.outsiders("read_coverage", func(eng string) map[string]any { return map[string]any{"engagement": eng} })
	read := db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}}
	if text, isErr := f.callTok(bob, read, "read_coverage", acme()); isErr {
		t.Errorf("a token that reads: %s", text)
	}
}

// read_coverage works on a clone, and in the simple workflow.
func TestReadCoverageOnCloneAndSimple(t *testing.T) {
	for name, f := range map[string]*fx{"clone": cloneOf(t, newFx(t)), "simple": newSimpleFx(t)} {
		f.covered("ATHN", store.CoverageRow{Test: "WSTG-ATHN-01", State: "not-applicable"})
		if got := f.coverage(f.member(), "chapter", "ATHN"); len(got) != 1 || got[0].Tests[0].State != "not-applicable" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
