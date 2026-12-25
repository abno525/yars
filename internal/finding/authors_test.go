package finding

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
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

// A field of Meta set directly writes the whole front matter again: a value
// that is no list of names comes along as it was read.
func TestCoAuthorsSurviveRewrite(t *testing.T) {
	value := func(b []byte) any {
		meta, _, err := split(string(b))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := yaml.Unmarshal([]byte(meta), &m); err != nil {
			t.Fatalf("%v in:\n%s", err, b)
		}
		return m["co_authors"]
	}
	for _, v := range []string{"{lead: bob, helper: [eve, 1]}", "[[bob]]", "[bob, null]", "[bob, {name: eve}]", "[*one, *team]", "[bob, eve]"} {
		in := []byte("---\nid: F-001\ntitle: 'SQLi '\nold: &team [carl]\nlead: &one dan\nco_authors: " + v + "\nauthor: alice\n---\n\n## Impact\n\nText.\n")
		f, err := Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		want := value(in)
		names := slices.Clone(f.Meta.CoAuthors)
		f.Meta.Title = "SQLi"
		if out := f.Bytes(); !reflect.DeepEqual(value(out), want) || !strings.Contains(string(out), "title: SQLi\n") {
			t.Errorf("%s, written again:\n%s", v, out)
		}
		if err := f.SetMeta("severity", "high"); err != nil {
			t.Fatal(err)
		}
		if out := f.Bytes(); !reflect.DeepEqual(value(out), want) || !slices.Equal(f.Meta.CoAuthors, names) {
			t.Errorf("%s, another key set, names %q:\n%s", v, f.Meta.CoAuthors, out)
		}
		if err := f.SetMeta("co_authors", []string{"eve"}); err != nil {
			t.Fatal(err)
		}
		f.Meta.Title = "Blind SQLi"
		if out := f.Bytes(); !reflect.DeepEqual(value(out), []any{"eve"}) {
			t.Errorf("%s, replaced:\n%s", v, out)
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

// authorAlone are the comparisons with the author that leave the co-authors
// out, and why each does.
var authorAlone = []struct{ file, line, why string }{
	{"internal/finding/authors.go", `return name != "" && (name == m.Author || slices.Contains(m.CoAuthors, name))`, "IsAuthor itself"},
	{"internal/finding/authors.go", `return slices.DeleteFunc(m.CoAuthors.usernames(), func(n string) bool { return n == m.Author })`, "CoAuthorNames leaves the author out"},
	{"internal/finding/authors.go", `if len(out) == 0 || len(out) == 1 && out[0] == m.Author {`, "who found it, not who wrote it"},
	{"internal/finding/authors.go", `return name != "" && name == m.Author`, "who found it, not who wrote it"},
	{"internal/store/board.go", `if !scanned && n.Author != writer && finding.ValidName(n.Author) {`, "a lead's writer"},
	{"internal/store/finders.go", `case from != "" && from != m.Author:`, "the author is handed over"},
	{"internal/store/finders.go", `case to == m.Author:`, "the author is handed over"},
	{"internal/web/workflow.go", `hand := slices.DeleteFunc(usernames(team), func(n string) bool { return n == m.Author || slices.Contains(m.Reviewers, n) })`, "a co-author can take the finding over"},
	{"internal/store/push.go", `if om.Author != nm.Author {`, "the key changed"},
	{"internal/finding/authors.go", `if m.Author == "" {`, "Authors of a file without an author"},
	{"internal/workflow/workflow.go", `return u.Username == m.Author || manager(u)`, "only the author chooses the co-authors"},
	{"internal/store/transition.go", `if r.Name == m.Author && r.ClearedHash != "" || r.Name != m.Author && m.IsAuthor(r.Name) && slices.Contains(m.ClearedBy, r.Name) {`, "a co-author's sign-off is kept only while it counts"},
	{"internal/store/tplversion.go", `if s.db == nil && vs[0].Author == System.Name && vs[0].Subject == viewSubject {`, "a commit's author"},
	{"internal/index/index.go", `(q.Author == "" || r.IsAuthor(q.Author)) && (q.Finder == "" || r.Meta.IsFinder(q.Finder)) && (text == "" || strings.Contains(r.hay, text))`, "a filter that is not set"},
	{"internal/web/export.go", `if !ok && d != nil && row.Author != "" {`, "whose key a send uses"},
	{"internal/history/history.go", `if bm.Author != am.Author {`, "the key changed"},
	{"internal/policy/policy.go", `if who := reserved[num]; who != u.Username && who != n.Author {`, "who has the number reserved"},
	{"internal/policy/policy.go", `case u.Username != was.Author && !manager(u): // not IsAuthor: a co-author does not choose`, "only the author chooses the co-authors"},
	{"internal/policy/policy.go", `if n.Author != u.Username {`, "who pushes a new finding"},
	{"internal/policy/policy.go", `ps = append(ps, problem{"author must be you (" + u.Username + ")", !ok || was.Author == n.Author})`, "who pushes a new finding"},
	{"internal/policy/policy.go", `if n.ID == of.Meta.ID && n.Author == of.Meta.Author {`, "the key cannot change"},
	{"internal/policy/policy.go", `own := !had || was.ID == n.ID && was.Author == n.Author`, "the key cannot change"},
	{"internal/policy/policy.go", `if n.Author != of.Meta.Author {`, "the key cannot change"},
}

// Who is asked for as the author of a finding can be a co-author: code that
// compares a name with Author asks IsAuthor instead, or has its reason above.
func TestAuthorComparisons(t *testing.T) {
	re := regexp.MustCompile(`\.Author\s*[!=]=|[!=]=\s*[\w.()]*\.Author\b`)
	seen := map[int]bool{}
	for _, top := range []string{"internal", "cmd"} {
		root := filepath.Join("..", "..")
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			for i, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if !re.MatchString(line) || strings.HasPrefix(line, "//") {
					continue
				}
				known := false
				for j, x := range authorAlone {
					if x.file == filepath.ToSlash(rel) && x.line == line {
						known, seen[j] = true, true
					}
				}
				if !known {
					t.Errorf("%s:%d: use Meta.IsAuthor, or write down here why not:\n\t%s", rel, i+1, line)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for j, x := range authorAlone {
		if !seen[j] {
			t.Errorf("%s has no such line any more: %s", x.file, x.line)
		}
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
