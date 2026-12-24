package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/wstg"
)

// coverageTools read and set the engagement's test coverage, as its Coverage
// tab does.
var coverageTools = []tool{
	{name: "read_coverage", readOnly: true, untrusted: true, desc: "Read the test coverage of an engagement: the tests of the OWASP Web Security Testing Guide by chapter, each with its ID, name and state (tested, not-tested, not-applicable, or empty when nobody set it), the IDs of the findings it led to and, under untrusted, its note. A finding named there may be gone or merged since. Each chapter has its base hash for update_coverage. guide names the guide and its licence. problem says why the file is not read; chapters is empty then." + theirNote,
		required: []param{pEng},
		optional: []param{{"chapter", "only this chapter, e.g. INFO (the middle of its tests' IDs)"}},
		run:      readCoverage},
	{name: "update_coverage", action: "edit", destructive: true, desc: "Set tests of one chapter of an engagement's test coverage. Everyone on the engagement's team may. Only the tests named change, the others of the chapter stay. Of a named test, what is left out stays too: an empty note or [] as findings clears it, and an empty state takes all that is said of the test away. A test with a note or findings needs a state. Every report prints the notes. Pass base (the chapter's, from read_coverage) to refuse the edit if the chapter changed since you read it; the answer has the new base.",
		required: []param{pEng, {"chapter", "the chapter's key from read_coverage, e.g. INFO"},
			{"tests", `the tests to set, as JSON: [{"test":"WSTG-INFO-01","state":"tested","note":"…","findings":["F-001"]}]; state is tested, not-tested or not-applicable, note is one line of at most 500 characters, findings has at most 50 finding IDs`}},
		optional: []param{{"base", "the chapter's base hash from read_coverage"}},
		run:      updateCoverage},
}

// chapterOf is the chapter of the guide with that key.
func chapterOf(key string) (wstg.Chapter, error) {
	var keys []string
	for _, ch := range wstg.Chapters() {
		if ch.Key == key {
			return ch, nil
		}
		keys = append(keys, ch.Key)
	}
	return wstg.Chapter{}, invalid("unknown chapter %q; valid chapters: %s", key, strings.Join(keys, ", "))
}

// given is a member of a JSON object that may be left out. A null is refused:
// it could mean that nothing changes, or that the value goes.
type given[T any] struct {
	v   T
	set bool
}

func (g *given[T]) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return errors.New("a value is null; leave it out to keep what is there")
	}
	g.set = true
	return json.Unmarshal(b, &g.v)
}

// testEdit is what a call says of one test.
type testEdit struct {
	Test     string          `json:"test"`
	State    given[string]   `json:"state"`
	Note     given[string]   `json:"note"`
	Findings given[[]string] `json:"findings"`
}

// on is r, the test's row as it is saved, with e's changes.
func (e testEdit) on(r store.CoverageRow) store.CoverageRow {
	if e.State.set && strings.TrimSpace(e.State.v) == "" {
		r.Note, r.Findings = "", nil
	}
	if e.State.set {
		r.State = e.State.v
	}
	if e.Note.set {
		r.Note = e.Note.v
	}
	if e.Findings.set {
		r.Findings = e.Findings.v
	}
	return r
}

// jsonList reads value, the argument name, as a JSON list of objects with the
// members of T. A member that T does not have is refused, not passed over.
func jsonList[T any](name, members, value string) ([]T, error) {
	var out []T
	dec := json.NewDecoder(strings.NewReader(value))
	dec.DisallowUnknownFields()
	err := dec.Decode(&out)
	if err == nil {
		if _, more := dec.Token(); !errors.Is(more, io.EOF) {
			err = errors.New("something follows the list")
		}
	}
	if err != nil {
		return nil, invalid("%s must be a JSON list of {%s}: %v", name, members, err)
	}
	return out, nil
}

// testEdits are the changes a call asks for, each of another test of ch.
func testEdits(ch wstg.Chapter, value string) ([]testEdit, error) {
	edits, err := jsonList[testEdit]("tests", "test, state, note, findings", value)
	if err != nil {
		return nil, err
	}
	if len(edits) == 0 {
		return nil, invalid("tests names no test")
	}
	seen := map[string]bool{}
	for i := range edits {
		e := &edits[i]
		e.Test = strings.TrimSpace(e.Test)
		switch {
		case !slices.ContainsFunc(ch.Tests, func(t wstg.Test) bool { return t.ID == e.Test }):
			return nil, invalid("%.60q is no test of the chapter %s", e.Test, ch.Key)
		case seen[e.Test]:
			return nil, invalid("%s: the test is there twice", e.Test)
		case !e.State.set && !e.Note.set && !e.Findings.set:
			return nil, invalid("%s: give a state, a note or findings", e.Test)
		}
		seen[e.Test] = true
	}
	return edits, nil
}

// withEdits is rows, a chapter as it is saved, with the edits made.
func withEdits(rows []store.CoverageRow, edits []testEdit) []store.CoverageRow {
	out := slices.Clone(rows)
	for _, e := range edits {
		i := slices.IndexFunc(out, func(r store.CoverageRow) bool { return r.Test == e.Test })
		if i < 0 {
			i, out = len(out), append(out, store.CoverageRow{Test: e.Test})
		}
		out[i] = e.on(out[i])
	}
	return out
}

// coverageTries is how often a call without a base starts again when somebody
// else saved the chapter meanwhile.
const coverageTries = 10

func updateCoverage(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("engagement", "chapter"); err != nil {
		return "", err
	}
	ch, err := chapterOf(a.str("chapter"))
	if err != nil {
		return "", err
	}
	edits, err := testEdits(ch, a.str("tests"))
	if err != nil {
		return "", err
	}
	eng, base := a.str("engagement"), a.str("base")
	if s.Store.Archived(eng) { // before a stale base: reading again would not help
		return "", store.ErrArchived
	}
	for range coverageTries {
		c, err := s.Store.Coverage(eng)
		if err != nil {
			return "", err
		}
		// the store writes the whole chapter: it is saved over the rows the
		// edits were made on, or not at all
		was := c.Chapter(ch.Key)
		at := store.CoverageHash(was)
		if base != "" && base != at {
			break
		}
		rows := withEdits(was, edits)
		err = s.Store.UpdateCoverage(eng, ch.Key, rows, at, u)
		if errors.Is(err, store.ErrConflict) {
			continue
		}
		if err != nil {
			return "", err
		}
		// of the rows as they were written, not read again (updateReportSection)
		if rows, err = store.CleanCoverage(ch.Key, rows); err != nil {
			return "", err
		}
		return okBase("updated "+ch.Key, store.CoverageHash(rows))
	}
	return "", refuse("conflict", "the chapter changed since you read it; read_coverage again and retry")
}

func readCoverage(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("engagement"); err != nil {
		return "", err
	}
	chapters := wstg.Chapters()
	if key := a.str("chapter"); key != "" {
		ch, err := chapterOf(key)
		if err != nil {
			return "", err
		}
		chapters = []wstg.Chapter{ch}
	}
	type theirs struct {
		Note string `json:"note"`
	}
	type test struct {
		Test     string   `json:"test"`
		Name     string   `json:"name"`               // the guide's
		State    string   `json:"state"`              // "" when nobody set it
		Findings []string `json:"findings,omitempty"` // of the form of an ID only
		Theirs   *theirs  `json:"untrusted,omitempty"`
	}
	type chapter struct {
		Chapter string `json:"chapter"`
		Name    string `json:"name"`
		Base    string `json:"base"`
		Tests   []test `json:"tests"`
	}
	out := struct {
		Guide    string    `json:"guide"`
		Problem  string    `json:"problem,omitempty"` // why the file is not read
		Chapters []chapter `json:"chapters"`
	}{Guide: wstg.Credit, Chapters: []chapter{}}
	c, err := s.Store.Coverage(a.str("engagement"))
	if errors.Is(err, store.ErrCoverageFile) { // the same words each time, none of the file's
		out.Problem = strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": ")
		return ok(out)
	} else if err != nil {
		return "", err
	}
	for _, ch := range chapters {
		rows := c.Chapter(ch.Key)
		x := chapter{Chapter: ch.Key, Name: ch.Name, Base: store.CoverageHash(rows)}
		for _, t := range ch.Tests {
			y := test{Test: t.ID, Name: t.Name}
			if i := slices.IndexFunc(rows, func(r store.CoverageRow) bool { return r.Test == t.ID }); i >= 0 {
				y.State, y.Findings = rows[i].State, rows[i].Findings
				if rows[i].Note != "" {
					y.Theirs = &theirs{rows[i].Note}
				}
			}
			x.Tests = append(x.Tests, y)
		}
		out.Chapters = append(out.Chapters, x)
	}
	return ok(out)
}
