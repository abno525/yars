package finding

import (
	"slices"
	"strings"
	"testing"
)

func finderFile(keys string) []byte {
	return []byte("---\nid: F-001\ntitle: XSS\nauthor: alice\n" + keys + "---\n\n## Description\n\nText.\n")
}

// The finders are usernames, each once, in the order of the file, and have none
// of the author's rights. The author counts beside others; alone they are as no
// list, which says the same.
func TestFinderNames(t *testing.T) {
	for _, c := range []struct {
		keys string
		want []string
	}{
		{"", nil},
		{"found_by: [eve, bob]\n", []string{"eve", "bob"}},
		{"found_by: eve\n", []string{"eve"}},
		{"found_by: [eve, eve, the team, alice, bob]\n", []string{"eve", "alice", "bob"}},
		{"found_by: alice\n", nil},
		{"found_by: {lead: eve}\n", nil},
	} {
		f, err := Parse(finderFile(c.keys))
		if err != nil {
			t.Fatalf("%q: %v", c.keys, err)
		}
		if got := f.Meta.FinderNames(); !slices.Equal(got, c.want) {
			t.Errorf("%q: finders %q, want %q", c.keys, got, c.want)
		}
		if f.Meta.IsAuthor("eve") {
			t.Errorf("%q: a finder is an author", c.keys)
		}
	}
}

// 1.1 kept a found_by key it did not know, whatever its shape: it survives a
// front matter that is written anew, beside a co_authors of another shape.
func TestFoundByOfAnotherShapeStays(t *testing.T) {
	f, err := Parse(finderFile("co_authors: {lead: bob}\nfound_by: {tool: burp}\n"))
	if err != nil {
		t.Fatal(err)
	}
	f.Meta.Title = "Stored XSS" // not through SetMeta: every key is written again
	got := string(f.Bytes())
	for _, want := range []string{"title: Stored XSS\n", "co_authors:\n    lead: bob\n", "found_by:\n    tool: burp\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}
