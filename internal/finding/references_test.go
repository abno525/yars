package finding

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// refForms are front matters with references in every form a file may have:
// before 1.1 the key was nobody's.
var refForms = []struct {
	name, yaml string
	items      []string
	list       bool
}{
	{"lines", "references:\n    - CWE-89 # the root\n    - A03:2021\n", []string{"CWE-89", "A03:2021"}, true},
	{"flush lines", "references:\n- CWE-89\n", []string{"CWE-89"}, true},
	{"brackets", "references: [CWE-89, A03:2021]\n", []string{"CWE-89", "A03:2021"}, true},
	{"one text", "references: see below\n", []string{"see below"}, false},
	{"one ID", "references: CWE-89\n", []string{"CWE-89"}, false},
	{"text of two lines", "references: |\n    see below\n    and above\n", []string{"see below and above"}, false},
	{"number", "references: 89\n", []string{"89"}, false},
	{"addresses", "references:\n    - https://example.com/a\n    - https://example.com/b\n", []string{"https://example.com/a", "https://example.com/b"}, true},
	{"map", "references:\n    b: two\n    a: [one, 1]\n", []string{"a: - one - 1 b: two"}, false},
	{"list with a number", "references: [CWE-89, 79]\n", []string{"CWE-89", "79"}, false},
	{"list with a map", "references:\n    - CWE-89\n    - url: https://example.com\n      note: x\n", []string{"CWE-89", "note: x url: https://example.com"}, false},
	{"list with an empty row", "references:\n    - CWE-89\n    -\n", []string{"CWE-89"}, false},
	{"list with an alias", "old: &id CWE-79\nreferences: [CWE-89, *id]\n", []string{"CWE-89", "CWE-79"}, true},
	{"alias", "old: &list [CWE-89, CWE-79]\nreferences: *list\n", []string{"CWE-89", "CWE-79"}, true},
	{"empty list", "references: []\n", nil, true},
	{"empty text", "references: \"\"\n", nil, false},
	{"nothing", "references:\n", nil, true},
}

func refFile(key string) string {
	return "---\nid: F-001\ntitle: SQLi # owner note\n" + key + "author: alice\n---\n\n## Impact\n\nText.\n"
}

func parseRefs(t *testing.T, file string) *Finding {
	t.Helper()
	f, err := Parse([]byte(file))
	if err != nil {
		t.Fatalf("%v in:\n%s", err, file)
	}
	return f
}

func TestReferencesForms(t *testing.T) {
	for _, c := range refForms {
		t.Run(c.name, func(t *testing.T) {
			in := refFile(c.yaml)
			f := parseRefs(t, in)
			if got := f.Meta.References; !slices.Equal(got.Items(), c.items) || got.IsList() != c.list {
				t.Errorf("items %q, list %v; want %q, %v", got.Items(), got.IsList(), c.items, c.list)
			}
			if _, ok := f.Meta.Extra["references"]; ok || f.Meta.Author != "alice" {
				t.Errorf("author %q, extra %v", f.Meta.Author, f.Meta.Extra)
			}
			if got := string(f.Bytes()); got != in {
				t.Errorf("got:\n%s\nwant:\n%s", got, in)
			}
			if err := f.SetMeta("author", "bob"); err != nil {
				t.Fatal(err)
			}
			if got, want := string(f.Bytes()), strings.Replace(in, "alice", "bob", 1); got != want {
				t.Errorf("another key set: got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
	if r := parseRefs(t, refFile("")).Meta.References; r.Items() != nil || !r.IsList() || !r.IsZero() {
		t.Errorf("no key: %+v", r)
	}
	if _, err := Parse([]byte(refFile("references: {a: 1, a: 2}\n"))); err == nil {
		t.Error("a map with a key twice is taken: 1.0 refused it")
	}
}

// A field of Meta set directly writes the whole front matter again: the
// value comes along as it was read, not only its texts.
func TestReferencesSurviveRewrite(t *testing.T) {
	for _, c := range refForms {
		t.Run(c.name, func(t *testing.T) {
			f := parseRefs(t, refFile(c.yaml))
			f.Meta.Title = "Blind SQLi"
			out := string(f.Bytes())
			g := parseRefs(t, out)
			if g.Meta.Title != "Blind SQLi" || !g.Meta.References.Equal(f.Meta.References) || !reflect.DeepEqual(g.Meta.References.raw, f.Meta.References.raw) {
				t.Errorf("%+v, before %+v; the file:\n%s", g.Meta.References, f.Meta.References, out)
			}
		})
	}
	f := parseRefs(t, refFile("references:\n    b: two\n    a: [one, 1]\n"))
	f.Meta.Title = "Blind SQLi"
	if out := string(f.Bytes()); !strings.Contains(out, "references:\n    a:\n        - one\n        - 1\n    b: two\n") {
		t.Errorf("a map is not there any more:\n%s", out)
	}
}

func TestSetReferences(t *testing.T) {
	in := "---\n" +
		"id: F-001\n" +
		"# owner note\n" +
		"title: SQLi   # another\n" +
		"custom_key: 'keep me'\n" +
		"---\n\n## Impact\n\nText.\n"
	f := parseRefs(t, in)
	ids := []string{"CWE-89", "A03:2021", "CVE-2024-3094"}
	if err := f.SetMeta("references", ids); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(in, "'keep me'\n", "'keep me'\nreferences:\n    - CWE-89\n    - A03:2021\n    - CVE-2024-3094\n", 1)
	if got := string(f.Bytes()); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if !f.Meta.References.Equal(NewReferences(ids...)) {
		t.Errorf("references %+v", f.Meta.References)
	}
	// the same list, set in Meta: the same key
	g := parseRefs(t, in)
	g.Meta.References = NewReferences(ids...)
	if h := parseRefs(t, string(g.Bytes())); !h.Meta.References.Equal(f.Meta.References) {
		t.Errorf("set in Meta:\n%s", g.Bytes())
	}
	if err := f.SetMeta("references", nil); err != nil {
		t.Fatal(err)
	}
	if got := string(f.Bytes()); got != in || !f.Meta.References.IsZero() {
		t.Fatalf("after the delete: %+v\n%s", f.Meta.References, got)
	}
}

func TestReferencesEqual(t *testing.T) {
	of := func(key string) References { return parseRefs(t, refFile(key)).Meta.References }
	list := NewReferences("CWE-89")
	if !of("references: [CWE-89]\n").Equal(list) || !of("references: []\n").Equal(References{}) || !NewReferences().IsZero() {
		t.Error("another layout of the same list is another list")
	}
	for name, r := range map[string]References{
		"one text":      of("references: CWE-89\n"),
		"no key":        {},
		"another order": NewReferences("CWE-79", "CWE-89"),
	} {
		if r.Equal(list) || list.Equal(r) {
			t.Errorf("%s equals the list of CWE-89", name)
		}
	}
	if NewReferences("CWE-79", "CWE-89").Equal(NewReferences("CWE-89", "CWE-79")) {
		t.Error("the order does not count")
	}
	// a value that is no list counts as a whole, not only by its text
	for _, c := range [][2]string{
		{"see below", "[see below, ~]"},
		{`"a: 1"`, "{a: 1}"},
		{"[a, b, 1]", `[a, b, "1", ~]`},
		{"89", `"89"`},
		{`""`, "[~]"},
	} {
		a, b := of("references: "+c[0]+"\n"), of("references: "+c[1]+"\n")
		if a.Equal(b) || b.Equal(a) {
			t.Errorf("%s equals %s", c[0], c[1])
		}
	}
	// and is the same one when it is read again, or in another layout
	for _, c := range refForms {
		if !of(c.yaml).Equal(of(c.yaml)) {
			t.Errorf("%s: not equal to itself", c.name)
		}
	}
	if !of("references: [1, .nan]\n").Equal(of("references: [1, .nan]\n")) {
		t.Error("a list with .nan: not equal to itself")
	}
	if !of("references: {a: 1, b: x}\n").Equal(of("references:\n    b: x\n    a: 1\n")) {
		t.Error("another layout of the same map is another map")
	}
	// what Items gives is the caller's own
	list.Items()[0] = "CWE-1"
	if list.Items()[0] != "CWE-89" {
		t.Error("a change of what Items gave changed the list")
	}
}
