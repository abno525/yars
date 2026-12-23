package finding

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// 1.0 took any value under co_authors, a key it did not know: every one still
// reads, the file stays as it is, and only usernames come out of it.
func TestCoAuthorsRead(t *testing.T) {
	for _, c := range []struct {
		name, value string
		want        []string
	}{
		{"a list", " [bob, eve]\n", []string{"bob", "eve"}},
		{"a block list", "\n    - bob\n    - eve\n", []string{"bob", "eve"}},
		{"a flush list", "\n- bob\n- eve\n", []string{"bob", "eve"}},
		{"one name", " bob\n", []string{"bob"}},
		{"null", " null\n", nil},
		{"null in the list", " [bob, null, ~]\n", []string{"bob"}},
		{"an empty list", " []\n", nil},
		{"an alias", " *team\n", []string{"carl"}},
		{"an alias in the list", " [bob, *one, *team]\n", []string{"bob", "dan"}},
		{"a list that holds itself", " &a [*a]\n", nil},
		{"a mapping", " {a: b}\n", nil},
		{"a list in the list", " [[bob]]\n", nil},
		{"a number", " [123]\n", []string{"123"}},
		{"a line break", " [\"bob\\neve\", eve]\n", []string{"eve"}},
		{"a bidi control", " [\"b\\u202eob\", eve]\n", []string{"eve"}},
		{"a sentence", " see the team page\n", nil},
		{"a leading dot", " [.git, eve]\n", []string{"eve"}},
		{"a name twice, and the author", " [eve, alice, bob, eve]\n", []string{"eve", "bob"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := "---\nid: F-001\ntitle: SQLi # owner note\nold: &team [carl]\nlead: &one dan\nco_authors:" + c.value + "author: alice\n---\n\n## Impact\n\nText.\n"
			type read struct {
				f   *Finding
				err error
			}
			done := make(chan read, 1)
			go func() {
				f, err := Parse([]byte(in))
				done <- read{f, err}
			}()
			var got read
			select {
			case got = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("it does not end")
			}
			if got.err != nil {
				t.Fatal(got.err)
			}
			if _, ok := got.f.Meta.Extra["co_authors"]; ok || got.f.Meta.Author != "alice" {
				t.Errorf("author %q, extra %v", got.f.Meta.Author, got.f.Meta.Extra)
			}
			if names := got.f.Meta.CoAuthorNames(); !slices.Equal(names, c.want) {
				t.Errorf("names %q of %q, want %q", names, got.f.Meta.CoAuthors, c.want)
			}
			if out := string(got.f.Bytes()); out != in {
				t.Errorf("the file changed:\n%s", out)
			}
		})
	}
	// a value that names nobody is not the same as no value: the checks see it
	for _, v := range []string{"{a: b}", "[[bob]]", "&a [*a]", "[null]"} {
		f, err := Parse([]byte("---\nid: F-001\nco_authors: " + v + "\n---\n"))
		if err != nil || len(f.Meta.CoAuthors) != 1 || ValidName(f.Meta.CoAuthors[0]) {
			t.Errorf("%s: %v, %v", v, f, err)
		}
	}
}

func TestIsAuthor(t *testing.T) {
	m := Meta{Author: "alice", CoAuthors: Names{"bob", "eve"}}
	for name, want := range map[string]bool{"alice": true, "bob": true, "eve": true, "carl": false, "": false, "Bob": false} {
		if m.IsAuthor(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
	if (Meta{CoAuthors: Names{""}}).IsAuthor("") {
		t.Error("nobody is an author")
	}
}

func TestAuthors(t *testing.T) {
	for _, c := range []struct {
		m    Meta
		want []string
	}{
		{Meta{Author: "alice"}, []string{"alice"}},
		{Meta{Author: "alice", CoAuthors: Names{"eve", "bob", "alice", "eve", "a b"}}, []string{"alice", "eve", "bob"}},
		{Meta{CoAuthors: Names{"bob"}}, []string{"bob"}},
		{Meta{}, nil},
	} {
		if got := c.m.Authors(); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %q, want %q", c.m, got, c.want)
		}
	}
}

// The list is set, changed and taken away; every other line stays byte for
// byte.
func TestSetCoAuthorsKeepsTheRest(t *testing.T) {
	const in = "---\n" +
		"id: F-001\n" +
		"title: SQLi   # owner note\n" +
		"co_authors: [eve,   bob] # with us\n" +
		"severity: medium\n" +
		"custom_key: 'keep me'\n" +
		"---\n\n## Impact\n\nText.\n"
	f, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	const old = "co_authors: [eve,   bob] # with us\n"
	if err := f.SetMeta("co_authors", []string{"bob", "carl"}); err != nil {
		t.Fatal(err)
	}
	out := string(f.Bytes())
	g, err := Parse([]byte(out))
	if err != nil || !slices.Equal(g.Meta.CoAuthors, Names{"bob", "carl"}) || !slices.Equal(f.Meta.CoAuthors, g.Meta.CoAuthors) {
		t.Fatalf("read back %v, %v:\n%s", g, err, out)
	}
	before, after, _ := strings.Cut(in, old)
	if !strings.HasPrefix(out, before) || !strings.HasSuffix(out, after) {
		t.Fatalf("another line changed:\n%s", out)
	}
	if err := f.SetMeta("co_authors", nil); err != nil {
		t.Fatal(err)
	}
	if got := string(f.Bytes()); got != before+after || len(f.Meta.CoAuthors) != 0 {
		t.Fatalf("after the delete:\n%s", got)
	}
	if err := f.SetMeta("co_authors", []string{"bob"}); err != nil {
		t.Fatal(err)
	}
	if got, want := string(f.Bytes()), strings.Replace(before+after, "'keep me'\n", "'keep me'\nco_authors:\n    - bob\n", 1); got != want {
		t.Fatalf("set again:\n%s\nwant:\n%s", got, want)
	}
}
