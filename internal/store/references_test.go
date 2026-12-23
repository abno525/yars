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
