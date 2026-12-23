package policy

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

const acmeBrand = "name: ACME Security\ncover: \"#102A43\"\naccent: \"#F2C230\"\nclassification: ACME RESTRICTED\n"

// aLogo is a small PNG.
func aLogo(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 30, 8))); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The files a director pushes under .yars/brands are held to what the server
// can open: <id>.yaml and, beside it, the logo <id>.png. Nobody below a
// director pushes one.
func TestPolicyBrandFiles(t *testing.T) {
	logo := aLogo(t)
	const others = "brands are <id>.yaml and <id>.png"
	f := newFx(t).on("")
	for _, c := range []struct {
		files map[string]string // under .yars
		want  string            // "" = accepted
	}{
		{map[string]string{"brands/acme.yaml": acmeBrand}, ""},
		{map[string]string{"brands/acme.yaml": acmeBrand, "brands/acme.png": logo}, ""},
		{map[string]string{"brands/acme.yaml": strings.Replace(acmeBrand, `"#102A43"`, "#102A43", 1)}, `brands/acme.yaml: cover: write it in quotes, like "#102A43"`},
		{map[string]string{"brands/acme.yaml": acmeBrand + "font: Arial\n"}, "brands/acme.yaml: yaml: unmarshal errors:\n  line 5: field font not found"},
		{map[string]string{"brands/Acme.yaml": acmeBrand}, "brands/Acme.yaml: brand ids are lowercase letters, digits, - and _ (the file is <id>.yaml)"},
		{map[string]string{"brands/acme.yaml": acmeBrand, "brands/acme.png": "no picture"}, "brands/acme.png: logo: cannot be read as a PNG"},
		{map[string]string{"brands/acme.png": logo}, "brands/acme.png: there is no acme.yaml"},
		{map[string]string{"brands/acme.yaml": acmeBrand, "brands/other.png": logo}, "brands/other.png: there is no other.yaml"},
		{map[string]string{"brands/Acme.png": logo}, "brands/Acme.png: " + others},
		{map[string]string{"brands/acme.yml": acmeBrand}, "brands/acme.yml: " + others},
		{map[string]string{"brands/README.md": "x\n"}, "brands/README.md: " + others},
		{map[string]string{"brands/old/acme.yaml": acmeBrand}, "brands/old/acme.yaml: " + others},
		{map[string]string{"brands": "x\n"}, "brands: " + others},
		{map[string]string{"Brands/acme.yaml": acmeBrand}, "Brands/acme.yaml: spell it .yars/brands"},
		{map[string]string{"brands/acme.YAML": acmeBrand}, "brands/acme.YAML: spell it .yaml"},
		{map[string]string{"brands/acme.PNG": logo}, "brands/acme.PNG: spell it .png"},
	} {
		edit := func(d string) {
			for p, body := range c.files {
				write(d, ".yars/"+p, body)
			}
		}
		f.reclone()
		if ps := f.push("dan", edit); c.want == "" && len(ps) != 0 || c.want != "" && (len(ps) != 1 || !has(ps, " .yars/"+c.want)) {
			t.Errorf("by a director: %q\nwant %q", ps, c.want)
		}
		f.reclone()
		if ps := f.push("alice", edit); len(ps) != len(c.files) || !has(ps, "only a director can change .yars") {
			t.Errorf("by a pentester: %q", ps)
		}
	}

	// a brand goes with its logo, its logo alone
	f.reclone()
	if ps := f.push("dan", func(d string) {
		write(d, ".yars/brands/acme.yaml", acmeBrand)
		write(d, ".yars/brands/acme.png", logo)
	}); len(ps) != 0 {
		t.Fatal(ps)
	}
	f.land()
	// what the server does not read can always go
	write(f.srv.Dir, ".yars/brands/notes.txt", "x\n")
	write(f.srv.Dir, ".yars/brands/Old.yaml", "x\n")
	git(t, f.srv.Dir, "add", ".yars")
	git(t, f.srv.Dir, "commit", "-qm", "by hand")
	for _, c := range []struct {
		gone []string
		want string
	}{
		{[]string{"acme.png"}, ""},
		{[]string{"acme.yaml"}, ".yars/brands/acme.yaml: delete acme.png too"},
		{[]string{"acme.yaml", "acme.png"}, ""},
		{[]string{"notes.txt", "Old.yaml"}, ""},
	} {
		edit := func(d string) {
			for _, n := range c.gone {
				if err := os.Remove(filepath.Join(d, ".yars", "brands", n)); err != nil {
					t.Fatal(err)
				}
			}
		}
		f.reclone()
		if ps := f.push("dan", edit); c.want == "" && len(ps) != 0 || c.want != "" && (len(ps) != 1 || !has(ps, c.want)) {
			t.Errorf("%v deleted: %q, want %q", c.gone, ps, c.want)
		}
		f.reclone()
		if ps := f.push("alice", edit); !has(ps, "only a director can change .yars") {
			t.Errorf("%v deleted by a pentester: %q", c.gone, ps)
		}
	}
}

// The languages a director pushes are held to what the server reads:
// <code>.yaml with words that are in the table. Nobody below a director pushes
// one, and none goes while a brand is in it.
func TestPolicyLanguages(t *testing.T) {
	const others = "languages are <code>.yaml"
	f := newFx(t).on("")
	for _, c := range []struct{ file, body, want string }{
		{"languages/de.yaml", "chapter.scope: Umfang\n", ""},
		{"languages/pt-br.yaml", "", ""},
		{"languages/de.yaml", "chapter.scop: Umfang\n", "languages/de.yaml: chapter.scop: there is no such word"},
		{"languages/de.yaml", "severity.high: schwerwiegend\n", "languages/de.yaml: severity.high: one line of 1 to 12 characters"},
		{"languages/en.yaml", "", "languages/en.yaml: en is built in"},
		{"languages/German.yaml", "", "languages/German.yaml: language files are <code>.yaml"},
		{"languages/de.yml", "", "languages/de.yml: " + others},
		{"languages/README.md", "x\n", "languages/README.md: " + others},
		{"languages/old/de.yaml", "", "languages/old/de.yaml: " + others},
		{"languages", "x\n", "languages: " + others},
		{"Languages/de.yaml", "", "Languages/de.yaml: spell it .yars/languages"},
		{"languages/de.YAML", "", "languages/de.YAML: spell it .yaml"},
	} {
		edit := func(d string) { write(d, ".yars/"+c.file, c.body) }
		f.reclone()
		if ps := f.push("dan", edit); c.want == "" && len(ps) != 0 || c.want != "" && (len(ps) != 1 || !has(ps, " .yars/"+c.want)) {
			t.Errorf("by a director: %q\nwant %q", ps, c.want)
		}
		f.reclone()
		if ps := f.push("alice", edit); len(ps) != 1 || !has(ps, "only a director can change .yars") {
			t.Errorf("by a pentester: %q", ps)
		}
	}

	f.reclone()
	if ps := f.push("dan", func(d string) {
		for _, code := range []string{"de", "fr", "it"} {
			write(d, ".yars/languages/"+code+".yaml", "chapter.scope: x\n")
		}
		write(d, ".yars/brands/acme.yaml", acmeBrand+"language: de\n")
		write(d, ".yars/brands/other.yaml", acmeBrand+"language: de\n")
		write(d, ".yars/brands/plain.yaml", acmeBrand)
	}); len(ps) != 0 {
		t.Fatal(ps)
	}
	f.land()
	write(f.srv.Dir, ".yars/languages/notes.txt", "x\n") // can always go
	git(t, f.srv.Dir, "add", ".yars")
	git(t, f.srv.Dir, "commit", "-qm", "by hand")
	remove := func(d, file string) {
		if err := os.Remove(filepath.Join(d, ".yars", file)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		what, want string
		edit       func(d string)
	}{
		{"one in use", " .yars/languages/de.yaml: language de is still used by: acme, other", func(d string) { remove(d, "languages/de.yaml") }},
		{"one nobody uses", "", func(d string) { remove(d, "languages/fr.yaml") }},
		{"a file that is no language", "", func(d string) { remove(d, "languages/notes.txt") }},
		{"one with its brands", "", func(d string) {
			remove(d, "languages/de.yaml")
			remove(d, "brands/acme.yaml")
			remove(d, "brands/other.yaml")
		}},
		{"one whose brands take another", "", func(d string) {
			remove(d, "languages/de.yaml")
			write(d, ".yars/brands/acme.yaml", acmeBrand+"language: it\n")
			write(d, ".yars/brands/other.yaml", acmeBrand)
		}},
	} {
		f.reclone()
		if ps := f.push("dan", c.edit); c.want == "" && len(ps) != 0 || c.want != "" && (len(ps) != 1 || !strings.HasSuffix(ps[0], c.want)) {
			t.Errorf("deleted, %s: %q, want %q", c.what, ps, c.want)
		}
	}
	f.reclone()
	if ps := f.push("alice", func(d string) { remove(d, "languages/fr.yaml") }); !has(ps, "only a director can change .yars") {
		t.Errorf("deleted by a pentester: %q", ps)
	}
}

// The language a pushed brand names is in the same tree, whatever lies in the
// server's folder: that may be a file no commit has.
func TestPolicyBrandLanguage(t *testing.T) {
	f := newFx(t).on("")
	const gone = " .yars/brands/acme.yaml: language: there is no .yars/languages/de.yaml"
	german := func(d string) { write(d, ".yars/brands/acme.yaml", acmeBrand+"language: de\n") }
	if ps := f.push("dan", german); len(ps) != 1 || !strings.HasSuffix(ps[0], gone) {
		t.Errorf("a language that is not there: %q", ps)
	}
	f.reclone()
	if ps := f.push("dan", func(d string) {
		write(d, ".yars/brands/acme.yaml", acmeBrand+"language: en\ndate_format: DD.MM.YYYY\n")
	}); len(ps) != 0 {
		t.Errorf("English: %q", ps)
	}
	write(f.srv.Dir, ".yars/languages/de.yaml", "")
	f.reclone()
	if ps := f.push("dan", german); len(ps) != 1 || !strings.HasSuffix(ps[0], gone) {
		t.Errorf("a language that no commit has: %q", ps)
	}
	if err := os.RemoveAll(filepath.Join(f.srv.Dir, ".yars", "languages")); err != nil {
		t.Fatal(err)
	}
	f.reclone()
	f.step("dan", func(d string) { write(d, ".yars/languages/de.yaml", "") })
	f.step("dan", german)
	if ps := f.check("dan", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
		t.Errorf("the language pushed before its brand: %q", ps)
	}
}

// A brand stays while an engagement names it: without it the engagement's
// reports would be refused. An engagement.yaml that does not read may name it.
func TestPolicyBrandInUse(t *testing.T) {
	f := newFx(t).on("")
	if ps := f.push("dan", func(d string) {
		write(d, ".yars/brands/acme.yaml", acmeBrand)
		write(d, ".yars/brands/acme.png", aLogo(t))
		write(d, ".yars/brands/other.yaml", acmeBrand)
	}); len(ps) != 0 {
		t.Fatal(ps)
	}
	f.land()
	drop := func(id string) func(string) {
		return func(d string) {
			os.Remove(filepath.Join(d, ".yars", "brands", id+".yaml"))
			os.Remove(filepath.Join(d, ".yars", "brands", id+".png"))
		}
	}
	e, err := f.st.Engagement("acme")
	if err != nil {
		t.Fatal(err)
	}
	e.Brand = "acme"
	if err := f.st.UpdateEngagement(e, user("dora")); err != nil {
		t.Fatal(err)
	}
	// an archived engagement is still exported
	if err := f.st.Archive("acme", user("dora")); err != nil {
		t.Fatal(err)
	}
	f.reclone()
	if ps := f.push("dan", drop("acme")); len(ps) != 1 || !strings.HasSuffix(ps[0], " .yars/brands/acme.yaml: brand acme is still used by: acme") {
		t.Fatalf("a brand in use deleted: %q", ps)
	}
	f.reclone()
	if ps := f.push("dan", drop("other")); len(ps) != 0 {
		t.Fatalf("a brand nobody names refused: %q", ps)
	}
	// it can be changed, and lose its logo
	f.reclone()
	if ps := f.push("dan", func(d string) {
		write(d, ".yars/brands/acme.yaml", strings.Replace(acmeBrand, "ACME Security", "ACME", 1))
		os.Remove(filepath.Join(d, ".yars", "brands", "acme.png"))
	}); len(ps) != 0 {
		t.Fatalf("a brand in use changed: %q", ps)
	}

	for i := range 11 {
		if err := f.st.CreateEngagement(store.Engagement{ID: fmt.Sprintf("e%02d", i), Name: "E", Brand: "acme"}, user("dora").GitAuthor()); err != nil {
			t.Fatal(err)
		}
	}
	f.reclone()
	if ps := f.push("dan", drop("acme")); len(ps) != 1 || !strings.HasSuffix(ps[0], "still used by: acme, e00, e01, e02, e03, e04, e05, e06, e07, e08 (+2 more)") {
		t.Fatalf("a brand twelve engagements name: %q", ps)
	}
	write(f.srv.Dir, "engagements/e05/engagement.yaml", "name: [\n")
	f.reclone()
	if ps := f.push("dan", drop("other")); len(ps) != 1 || !has(ps, " .yars/brands/other.yaml: engagement e05: yaml: ") {
		t.Fatalf("an engagement.yaml that does not read: %q", ps)
	}
}

// An engagement takes a brand the server has. A value that was there before
// is not looked at: the engagement can still be edited.
func TestPolicyEngagementBrand(t *testing.T) {
	f := newFx(t)
	has1 := func(ps []string, want string) bool { return len(ps) == 1 && has(ps, " engagement.yaml: "+want) }
	brand := func(id string) func(string) {
		return func(d string) {
			b, err := os.ReadFile(filepath.Join(d, "engagement.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			text, _, _ := strings.Cut(string(b), "brand:")
			if id != "" {
				text += "brand: " + id + "\n"
			}
			write(d, "engagement.yaml", text)
		}
	}
	// without the server's brands at hand only the form is checked
	if ps := f.push("dora", brand("gone")); len(ps) != 0 {
		t.Fatalf("no brands to check against: %q", ps)
	}
	f.c.Brand = func(id string) error {
		if id == "acme" {
			return nil
		}
		return errors.New("brand " + id + ": .yars/brands/" + id + ".yaml not found")
	}
	f.reclone()
	if ps := f.push("dora", brand("acme")); len(ps) != 0 {
		t.Fatalf("a brand that is there: %q", ps)
	}
	f.reclone()
	if ps := f.push("dora", brand("gone")); !has1(ps, "brand gone: .yars/brands/gone.yaml not found") {
		t.Fatalf("a brand that is not there: %q", ps)
	}
	f.reclone()
	if ps := f.push("dora", brand("ACME")); !has1(ps, "brand must be the id of a brand") {
		t.Fatalf("no id of a brand: %q", ps)
	}

	for _, old := range []string{"gone", "OLD"} {
		brand(old)(f.repo().Dir)
		git(t, f.repo().Dir, "commit", "-qam", "from before")
		f.reclone()
		if ps := f.push("dora", func(d string) {
			b, _ := os.ReadFile(filepath.Join(d, "engagement.yaml"))
			write(d, "engagement.yaml", strings.Replace(string(b), "name: ACME", "name: ACME portal", 1))
		}); len(ps) != 0 {
			t.Errorf("another value beside brand: %s: %q", old, ps)
		}
		f.reclone()
		if ps := f.push("dora", brand("gone-too")); !has1(ps, "brand gone-too: ") {
			t.Errorf("from %s to a brand that is not there: %q", old, ps)
		}
		f.reclone()
		if ps := f.push("dora", brand("")); len(ps) != 0 {
			t.Errorf("brand: %s taken away: %q", old, ps)
		}
	}
}

// The brand an engagement names counts as the push leaves it, as all that
// engagement.yaml says: a later commit can put it right, and one that edits
// another value does not hide it. The main repository's brand files count in
// every commit.
func TestPolicyBrandRepaired(t *testing.T) {
	f := newFx(t)
	f.c.Brand = func(id string) error {
		if id == "acme" {
			return nil
		}
		return errors.New("brand " + id + ": .yars/brands/" + id + ".yaml not found")
	}
	named := func(name, brand string) func(string) {
		return func(d string) {
			write(d, "engagement.yaml", "name: "+name+"\ntype: pentest\nbrand: "+brand+"\n")
		}
	}
	f.step("dora", named("ACME", "gone"))
	f.step("dora", named("ACME", "acme"))
	if ps := f.check("dora", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
		t.Errorf("repaired: %q", ps)
	}
	f.reclone()
	f.step("dora", named("ACME", "gone"))
	last := f.step("dora", named("ACME portal", "gone"))
	if ps := f.check("dora", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 1 || !hasLine(ps, "commit "+last+" engagement.yaml: ", "brand gone: ") {
		t.Errorf("another value edited after it: %q", ps)
	}

	f.on("").reclone()
	bad := f.step("dan", func(d string) { write(d, ".yars/brands/acme.yaml", "name: ACME\n") })
	f.step("dan", func(d string) { write(d, ".yars/brands/acme.yaml", acmeBrand) })
	if ps := f.check("dan", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 1 || !hasLine(ps, "commit "+bad+" .yars/brands/acme.yaml: ", "") {
		t.Errorf("a brand file: %q", ps)
	}
}

// The store and package export read a brand's id the same way (the store
// cannot import export).
func TestPolicyBrandIDsAgree(t *testing.T) {
	for id, want := range map[string]bool{"acme": true, "a-b_1": true, "1": true, strings.Repeat("a", 40): true,
		"A": false, "-x": false, "_x": false, "a.b": false, "../x": false, "a\n": false, strings.Repeat("a", 41): false} {
		err := store.CheckEngagement(nil, store.Engagement{Name: "A", Type: "pentest", Brand: id})
		if (err == nil) != want || export.IDRe.MatchString(id) != want {
			t.Errorf("%q: the store says %v, export %v, want %v", id, err, export.IDRe.MatchString(id), want)
		}
	}
}
