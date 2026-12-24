package mcp

import (
	"context"
	"errors"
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
