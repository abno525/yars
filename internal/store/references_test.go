package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// cwes are the IDs CWE-1 to CWE-n.
func cwes(n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("CWE-%d", i+1))
	}
	return out
}

// refsFile is a finding file with the front matter lines key.
func refsFile(t *testing.T, key string) *finding.Finding {
	t.Helper()
	f, err := finding.Parse([]byte("---\nid: F-001\ntitle: SQLi\n" + key + "---\n\n## Impact\n\nText.\n"))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

const noRef = " is not a CWE, OWASP or CVE ID (CWE-89, A03:2021, CVE-2024-3094)"

func TestCleanReferences(t *testing.T) {
	for _, c := range []struct {
		name string
		rows []string
		want []string
		err  string
	}{
		{"loose spellings, empty rows", []string{" cwe-089", "", "a3-2021", "  ", "cve 2024 3094"}, []string{"CWE-89", "A03:2021", "CVE-2024-3094"}, ""},
		{"a row twice, in two spellings", []string{"CWE-89", "CWE-79", "cwe 89"}, []string{"CWE-89", "CWE-79"}, ""},
		{"nothing", []string{"", " "}, nil, ""},
		{"the row's number counts the empty ones", []string{"", "", "see below", "CWE-x"}, nil, "reference 3: see below" + noRef},
		{"50", append(cwes(50), "cwe-1", ""), cwes(50), ""},
		{"51", cwes(51), nil, "at most 50 references"},
	} {
		got, err := CleanReferences(c.rows)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if c.err == "" && err != nil || c.err != "" && (!errors.Is(err, ErrInvalidValue) || err.Error() != ErrInvalidValue.Error()+": "+c.err) {
			t.Errorf("%s: %v, want %q", c.name, err, c.err)
		}
	}
}

// What a push may carry is what the website would write.
func TestReferencesProblems(t *testing.T) {
	const noList = "references must be a list of IDs, one per line"
	for _, c := range []struct {
		name, key string
		want      []string
	}{
		{"none", "", nil},
		{"IDs", "references: [CWE-89, A03:2021, CVE-2024-3094]\n", nil},
		{"a text", "references: see below\n", []string{noList}},
		{"an ID that is no list", "references: CWE-89\n", []string{noList}},
		{"a map", "references: {cwe: 89}\n", []string{noList}},
		{"a number in the list", "references: [cwe-89, 79]\n", []string{noList}},
		{"another spelling", "references: [CWE-79, cwe-89]\n", []string{"references: item 2: write CWE-89"}},
		{"an address and an OWASP ID that is none", "references: [CWE-79, https://example.com, A11:2021]\n", []string{
			"references: item 2: https://example.com" + noRef,
			"references: item 3: A11:2021 is not in the OWASP Top 10 of 2021 or 2025 or the API Security Top 10 of 2023",
		}},
		{"an empty item", "references: [CWE-79, \"\"]\n", []string{"references: item 2: the ID is empty"}},
		{"an ID twice", "references: [CWE-89, CWE-79, CWE-89]\n", []string{"references: item 3: CWE-89 is listed twice"}},
		{"an ID twice, in two spellings", "references: [CWE-89, cwe-89]\n", []string{"references: item 2: CWE-89 is listed twice"}},
		{"50", "references: [" + strings.Join(cwes(50), ", ") + "]\n", nil},
		{"51 of anything", "references: [see below, " + strings.Join(cwes(50), ", ") + "]\n", []string{"references: at most 50 IDs"}},
	} {
		if got := ReferencesProblems(refsFile(t, c.key).Meta.References); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// what the website stores passes
	clean, err := CleanReferences([]string{"cwe 89", "api01:2023", "cwe89", "cve-1999-0001"})
	if err != nil {
		t.Fatal(err)
	}
	if ps := ReferencesProblems(finding.NewReferences(clean...)); len(ps) != 0 {
		t.Errorf("%q: %q", clean, ps)
	}
}

func TestReferencesOf(t *testing.T) {
	const page = "https://example.com/advisory"
	known, other := ReferencesOf(refsFile(t, "references: [CWE-89, "+page+", CWE-89]\n").Meta)
	if len(known) != 1 || known[0].ID != "CWE-89" || !slices.Equal(other, []string{page}) {
		t.Errorf("a list: %+v, %q", known, other)
	}
	if known, other = ReferencesOf(refsFile(t, "references: CWE-89\n").Meta); len(known) != 1 || known[0].ID != "CWE-89" || other != nil {
		t.Errorf("one text: %+v, %q", known, other)
	}
}

// wantRefs checks the reference list of finding fd of engagement e.
func wantRefs(t *testing.T, s *Store, e, fd string, want ...string) {
	t.Helper()
	ref, err := s.Finding(e, fd)
	if err != nil {
		t.Fatal(err)
	}
	if r := ref.F.Meta.References; !r.IsList() || !slices.Equal(r.Items(), want) {
		t.Fatalf("%s references %q, want %q", fd, r.Items(), want)
	}
}

// approved takes the finding of ready to complete.
func approved(t *testing.T, s *Store, fd string) {
	t.Helper()
	for _, err := range []error{
		s.Transition(eng, fd, workflow.Submit, "", uAlice),
		s.Transition(eng, fd, workflow.Clear, "", uBob),
		s.Transition(eng, fd, workflow.Approve, "", uDora),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// A list is written with the IDs in their one spelling, in a commit of its
// own, over the list that was read only.
func TestUpdateReferences(t *testing.T) {
	s, dir, fd := newFinding(t)
	none := ReferencesHash(load(t, s, fd).F.Meta)
	if none == "" {
		t.Fatal("no base")
	}
	if err := s.UpdateReferences(eng, fd, []string{"cwe-089", "", "a3-2021", "CWE-89"}, none, alice); err != nil {
		t.Fatal(err)
	}
	wantRefs(t, s, eng, fd, "CWE-89", "A03:2021")
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: edit classification" {
		t.Fatalf("commit %q", got)
	}
	if err := s.UpdateReferences(eng, fd, []string{"CWE-79"}, none, bob); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale base: %v", err)
	}
	now := ReferencesHash(load(t, s, fd).F.Meta)
	if err := s.UpdateReferences(eng, fd, []string{"CWE-89", "nope"}, now, bob); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "reference 2: nope") {
		t.Fatalf("a wrong ID: %v", err)
	}
	// another order is another list
	if err := s.UpdateReferences(eng, fd, []string{"A03:2021", "CWE-89"}, now, bob); err != nil {
		t.Fatal(err)
	}
	wantRefs(t, s, eng, fd, "A03:2021", "CWE-89")
	// an empty list takes the key out
	if err := s.UpdateReferences(eng, fd, []string{" "}, "", bob); err != nil {
		t.Fatal(err)
	}
	if b := string(rawFile(t, dir, fd)); strings.Contains(b, "references") {
		t.Fatalf("the key is left:\n%s", b)
	}
}

// Saving the list as it is writes nothing: a sign-off stays, also with a
// hand-written layout. A changed list drops it.
func TestUpdateReferencesSameListKeepsSignOff(t *testing.T) {
	s, dir, fd := ready(t)
	pushed(t, dir, fd, "\n---\n", "\nreferences: [ CWE-89,   A03:2021 ]\n---\n")
	if err := errors.Join(s.Transition(eng, fd, workflow.Submit, "", uAlice), s.Transition(eng, fd, workflow.Clear, "", uBob)); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	if err := s.UpdateReferences(eng, fd, []string{"cwe-89", "A03:2021"}, ReferencesHash(load(t, s, fd).F.Meta), uAlice); err != nil {
		t.Fatal(err)
	}
	if last(t, dir, "%H") != head || !slices.Equal(load(t, s, fd).F.Meta.ClearedBy, []string{"bob"}) {
		t.Fatal("the same list was written")
	}
	if err := s.UpdateReferences(eng, fd, []string{"CWE-89"}, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "verification" || len(m.ClearedBy) != 0 {
		t.Fatalf("a new list: %s, cleared by %v", m.Status, m.ClearedBy)
	}
}

// A text that is no list is replaced by the list the editor sends.
func TestUpdateReferencesOverText(t *testing.T) {
	s, dir, fd := newFinding(t)
	pushed(t, dir, fd, "\n---\n", "\nreferences: CWE-89\n---\n")
	if err := s.UpdateReferences(eng, fd, []string{"CWE-89"}, ReferencesHash(load(t, s, fd).F.Meta), alice); err != nil {
		t.Fatal(err)
	}
	wantRefs(t, s, eng, fd, "CWE-89")
}

// A director's edit of an approved finding keeps it approved.
func TestDirectorReferencesKeepApproval(t *testing.T) {
	s, _, fd := ready(t)
	approved(t, s, fd)
	if err := s.UpdateReferences(eng, fd, []string{"CWE-89"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if st := load(t, s, fd).F.Meta.Status; st != "complete" {
		t.Fatalf("status %s", st)
	}
}

// Others cannot edit a complete finding, and nobody an archived one.
func TestReferencesLocked(t *testing.T) {
	s, _, fd := ready(t)
	approved(t, s, fd)
	if err := s.UpdateReferences(eng, fd, []string{"CWE-89"}, "", uAlice); !denied(err) {
		t.Fatalf("a complete finding: %v", err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateReferences(eng, fd, []string{"CWE-89"}, "", uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("an archived one: %v", err)
	}
	wantRefs(t, s, eng, fd)
}

// In the simple workflow anybody edits, and complete stays complete.
func TestReferencesSimple(t *testing.T) {
	s, dir, fd := simpleDraft(t)
	if err := s.Transition(eng, fd, workflow.Complete, "", sAnna); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateReferences(eng, fd, []string{"cve-2024-3094"}, "", sBen); err != nil {
		t.Fatal(err)
	}
	wantRefs(t, s, eng, fd, "CVE-2024-3094")
	if st, by := load(t, s, fd).F.Meta.Status, last(t, dir, "%an"); st != "complete" || by != "ben" {
		t.Fatalf("status %s, commit by %s", st, by)
	}
}

// A template has references. A finding made from it takes them, and so does
// its retest's copy.
func TestTemplateReferences(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "sqli", "SQL injection")
	tp, err := s.Template("sqli")
	if err != nil {
		t.Fatal(err)
	}
	e := ReferencesEdit{Rows: []string{"cwe 89", "a03:2021"}, Base: ReferencesHash(tp.F.Meta)}
	if err := s.UpdateTemplateReferences("sqli", e, alice); err != nil {
		t.Fatal(err)
	}
	if got := mainLast(t, dir, "%an|%s"); got != "alice|templates: save sqli" {
		t.Fatalf("commit %q", got)
	}
	if err := s.UpdateTemplateReferences("sqli", ReferencesEdit{Rows: []string{"CWE-79"}, Base: e.Base}, bob); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale base: %v", err)
	}
	if err := s.UpdateTemplateReferences("sqli", ReferencesEdit{Rows: []string{"nope"}}, bob); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("a wrong ID: %v", err)
	}
	if err := s.UpdateTemplateReferences("none", ReferencesEdit{}, bob); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no template: %v", err)
	}
	ref, err := s.CreateFindingFrom(eng, "SQLi in login", "sqli", alice)
	if err != nil {
		t.Fatal(err)
	}
	wantRefs(t, s, eng, ref.Dir, "CWE-89", "A03:2021")
	if err := s.UpdateCVSS(eng, ref.Dir, vec98, map[string]string{"C": "every table", "I": "every table", "A": "drops tables"}, "", alice); err != nil {
		t.Fatal(err)
	}
	canReview(t, s, eng, "bob")
	approve(t, s, eng, ref.Dir)
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{ref.Dir}, "", uDora); err != nil {
		t.Fatal(err)
	}
	wantRefs(t, s, "rt", ref.Dir, "CWE-89", "A03:2021")
}

// A merge adds the IDs the target lacks after its own, however many there
// are then. Texts that are no IDs stay with their finding.
func TestMergeReferences(t *testing.T) {
	const key = "\n---\n"
	many := cwes(80)
	for _, c := range []struct {
		name, dst, src string
		want           []string
	}{
		{"a union in order", "[CWE-89, A03:2021]", "[CWE-79, cwe-89, see below, CWE-20]", []string{"CWE-89", "A03:2021", "CWE-79", "CWE-20"}},
		{"none in the target", "", "[CWE-79]", []string{"CWE-79"}},
		{"none in the source", "[CWE-89]", "", []string{"CWE-89"}},
		{"another spelling in the target", "[cwe-89]", "[CWE-89, CWE-79]", []string{"cwe-89", "CWE-79"}},
		{"more than a Save takes", "[" + strings.Join(many[:40], ", ") + "]", "[" + strings.Join(many[40:], ", ") + "]", many},
		{"a source that is no list", "[CWE-89]", "CWE-79", []string{"CWE-89", "CWE-79"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, dir, dst := newFinding(t)
			src, err := s.CreateFinding(eng, "Second", alice)
			if err != nil {
				t.Fatal(err)
			}
			for fd, v := range map[string]string{dst: c.dst, src.Dir: c.src} {
				if v != "" {
					pushed(t, dir, fd, key, "\nreferences: "+v+key)
				}
			}
			if err := s.Merge(eng, src.Dir, dst, uDora); err != nil {
				t.Fatal(err)
			}
			wantRefs(t, s, eng, dst, c.want...)
		})
	}
	// the target's own text is not replaced
	s, dir, dst := newFinding(t)
	src, err := s.CreateFinding(eng, "Second", alice)
	if err != nil {
		t.Fatal(err)
	}
	const line = "\nreferences: see below # ours\n"
	pushed(t, dir, dst, key, line+"---\n")
	pushed(t, dir, src.Dir, key, "\nreferences: [CWE-79]"+key)
	if err := s.Merge(eng, src.Dir, dst, uDora); err != nil {
		t.Fatal(err)
	}
	if b := string(rawFile(t, dir, dst)); !strings.Contains(b, line) || strings.Contains(b, "CWE-79") {
		t.Fatalf("the target's text:\n%s", b)
	}
}

// A finding from before the key was YARS's own keeps what it has there: its
// other parts are edited as before, and nothing refuses the file.
func TestOldReferencesKept(t *testing.T) {
	const line = "\nreferences: see below # ours\n"
	s, dir, fd := ready(t)
	file := filepath.Join(dir, "engagements", eng, "findings", fd, "finding.md")
	if err := os.WriteFile(file, []byte(strings.Replace(string(rawFile(t, dir, fd)), "\n---\n", line+"---\n", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, filepath.Join(dir, "engagements", eng), "commit", "-qam", "by hand")
	for _, step := range []error{
		s.Transition(eng, fd, workflow.Submit, "", uAlice),
		s.Transition(eng, fd, workflow.Clear, "", uBob),
		s.Transition(eng, fd, workflow.Approve, "", uDora),
	} {
		if step != nil {
			t.Fatal(step)
		}
	}
	f := load(t, s, fd).F
	if ps := FindingProblems(config.Default(), f, f); len(ps) != 0 {
		t.Errorf("the file as it is: %q", ps)
	}
	if ps := FindingProblems(config.Default(), f, nil); len(ps) != 1 {
		t.Errorf("as a new file: %q", ps)
	}
	if err := s.UpdateDetails(eng, fd, map[string]string{"Location": "POST /x"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if raw := string(rawFile(t, dir, fd)); !strings.Contains(raw, line) || !strings.Contains(raw, "POST /x") {
		t.Errorf("after the edit:\n%s", raw)
	}
	if st := load(t, s, fd).F.Meta.Status; st != "complete" {
		t.Errorf("status %s", st)
	}
}
