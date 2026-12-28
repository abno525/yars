package export

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
	"github.com/abno525/yars/internal/workflow"
)

// Brands and exporters ask for a director themselves, and an exporter's service
// for an admin: whoever else asks changes no file and makes no commit.
func TestSettingsAskTheirRight(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), nil)
	pen, director := config.User{Username: "pen", Role: "pentester"}, config.User{Username: "dan", Role: "director"}
	boss := config.User{Username: "ann", Role: "director", IsAdmin: true}
	brand := BrandSave{Brand: Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F26B1D"}, New: true}
	file := Exporter{ID: "html", Name: "HTML", Type: "pandoc", Format: "html", Statuses: []string{"complete"}}
	service := Exporter{ID: "jira", Name: "Jira", Type: "jira", Statuses: []string{"complete"},
		Jira: &JiraConf{BaseURL: "https://jira.example.com", Project: "SEC", IssueType: "Bug", UserEnv: "JIRA_USER", TokenEnv: "JIRA_TOKEN"}}

	if err := SaveBrand(st, brand, director); err != nil {
		t.Fatal(err)
	}
	if err := SaveExporter(st, nil, file, nil, director); err != nil {
		t.Fatal(err)
	}
	head, err := gitrepo.ReadHead(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	other := brand
	other.ID = "other"
	for name, err := range map[string]error{
		"a brand":            SaveBrand(st, other, pen),
		"a brand's deletion": DeleteBrand(st, "acme", pen),
		"an exporter":        SaveExporter(st, &file, file, nil, pen),
		"its deletion":       DeleteExporter(st, "html", pen),
	} {
		var no *workflow.Denied
		if !errors.As(err, &no) {
			t.Errorf("%s by a pentester: %v", name, err)
		}
	}
	var no *Refused
	if err := SaveExporter(st, nil, service, nil, director); !errors.As(err, &no) || no.Msg != AdminOnly {
		t.Errorf("a service by a director who is no admin: %v", err)
	}
	if err := SaveBrand(st, brand, director); !errors.As(err, &no) {
		t.Errorf("an ID twice: %v", err)
	}
	stale := brand
	stale.New, stale.Base = false, "0"
	var changed *BrandChanged
	if err := SaveBrand(st, stale, director); !errors.As(err, &changed) || changed.Gone || changed.Hash == "" {
		t.Errorf("a brand saved meanwhile: %v", err)
	}
	if now, _ := gitrepo.ReadHead(r.Dir); now != head {
		t.Fatal("a refused change is committed")
	}

	if err := SaveExporter(st, nil, service, nil, boss); err != nil {
		t.Errorf("a service by an admin: %v", err)
	}
	if err := DeleteBrand(st, "acme", director); err != nil {
		t.Error(err)
	}
	if _, err := ReadBrand(BrandsDir(r.Dir), "acme"); err == nil {
		t.Error("the deleted brand is still there")
	}
}

// Where a service is, is asked again once the save has the lock of the main
// repository: of the account as it is then, over the destination as it is then.
func TestServiceWhenTheMainLockIsFree(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(filepath.Join(t.TempDir(), "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	boss, director := config.User{Username: "ann", Role: "director", IsAdmin: true}, config.User{Username: "dan", Role: "director"}
	for _, u := range []config.User{boss, director, {Username: "root", Role: "director", IsAdmin: true}} {
		if err := d.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	st := store.New(r, config.Default(), d)
	at := func(name, address string) Exporter {
		return Exporter{ID: "jira", Name: name, Type: "jira", Statuses: []string{"complete"},
			Jira: &JiraConf{BaseURL: address, Project: "SEC", IssueType: "Bug", UserEnv: "JIRA_USER", TokenEnv: "JIRA_TOKEN"}}
	}
	const old, now = "https://jira.example.com", "https://jira.example.org"
	was := at("Jira", old)

	// refused saves ex over prev as u, makes the change do once the save waits,
	// and gives the lock back
	refused := func(what string, prev *Exporter, ex Exporter, u config.User, do func() error) {
		t.Helper()
		unlock := st.LockMain()
		done := make(chan error, 1)
		go func() { done <- SaveExporter(st, prev, ex, nil, u) }()
		for end := time.Now().Add(30 * time.Second); st.LockStates()[0].Waiting == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				unlock()
				t.Fatalf("%s: the save does not wait for the lock", what)
			}
		}
		derr := do()
		head, herr := gitrepo.ReadHead(r.Dir)
		unlock()
		err := <-done
		if err := errors.Join(derr, herr); err != nil {
			t.Fatal(err)
		}
		var no *Refused
		if !errors.As(err, &no) || no.Msg != AdminOnly {
			t.Errorf("%s: %v", what, err)
		}
		if after, _ := gitrepo.ReadHead(r.Dir); after != head {
			t.Errorf("%s: it was committed", what)
		}
	}

	refused("a new one, no admin any more", nil, was, boss, func() error { return d.SetAdmin("ann", false) })
	if err := d.SetAdmin("ann", true); err != nil {
		t.Fatal(err)
	}
	if err := SaveExporter(st, nil, was, nil, boss); err != nil {
		t.Fatal(err)
	}
	refused("another address, no admin any more", &was, at("Jira", now), boss, func() error { return d.SetAdmin("ann", false) })
	renamed := at("Tracker", old)
	if err := SaveExporter(st, &was, renamed, nil, director); err != nil {
		t.Errorf("another name by a director: %v", err)
	}
	refused("the address it had before", &renamed, at("Jira", old), director, func() error {
		data, err := yaml.Marshal(at("Tracker", now))
		if err != nil {
			return err
		}
		file := exportersRel + "jira.yaml"
		if err := os.WriteFile(filepath.Join(r.Dir, file), data, 0o600); err != nil {
			return err
		}
		return r.Commit([]string{file}, "another address", boss.GitAuthor())
	})
}

// A language is saved by a director when it reads, and deleted when no brand is
// in it. The English words are a file like any other language's.
func TestLanguageSettings(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), nil)
	pen, director := config.User{Username: "pen", Role: "pentester"}, config.User{Username: "dan", Role: "director"}
	codes := func() string {
		ls, errs := LoadLanguages(LanguagesDir(r.Dir))
		out := make([]string, 0, len(ls))
		for _, l := range ls {
			out = append(out, l.Code)
		}
		if len(errs) > 0 {
			t.Errorf("languages: %v", errs)
		}
		return strings.Join(out, " ")
	}
	texts, err := LanguageFile(r.Dir, "en")
	if err != nil {
		t.Fatal(err)
	}
	if w, err := ParseLanguage("de.yaml", texts); err != nil || !maps.Equal(w, english) {
		t.Errorf("the English words as a file: %v\n%s", err, texts)
	}
	if !strings.HasPrefix(string(texts), "cover.pentest: Penetration test report\ncover.retest: Retest report\n") {
		t.Errorf("not in the order of the report:\n%s", texts)
	}
	for _, name := range []string{"de.yaml", "pt-br.yaml"} {
		if err := SaveLanguage(st, name, texts, director); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	short := []byte("chapter.scope: Umfang\n")
	if err := SaveLanguage(st, "de.yaml", short, director); err != nil {
		t.Fatal(err)
	}
	if b, err := LanguageFile(r.Dir, "de"); err != nil || string(b) != string(short) || codes() != "de pt-br" {
		t.Errorf("saved again: %q %v, %s", b, err, codes())
	}

	for _, c := range []struct{ file, body, says string }{
		{"en.yaml", "", "en is built in"},
		{"German.yaml", "", "language files are <code>.yaml, like de.yaml or pt-br.yaml"},
		{"../de.yaml", "", "language files are <code>.yaml, like de.yaml or pt-br.yaml"},
		{"fr.yaml", "chapter.scop: x\n", "chapter.scop: there is no such word"},
	} {
		var no *Refused
		if err := SaveLanguage(st, c.file, []byte(c.body), director); !errors.As(err, &no) || no.Msg != c.says {
			t.Errorf("%s: %v, want %s", c.file, err, c.says)
		}
	}
	var denied *workflow.Denied
	if err := SaveLanguage(st, "fr.yaml", nil, pen); !errors.As(err, &denied) {
		t.Errorf("a save by a pentester: %v", err)
	}
	if err := DeleteLanguage(st, "de", pen); !errors.As(err, &denied) {
		t.Errorf("a deletion by a pentester: %v", err)
	}
	for _, code := range []string{"fr", "en", "../brands/acme", ""} {
		if _, err := LanguageFile(r.Dir, code); code != "en" && !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the file of %q: %v", code, err)
		}
		if err := DeleteLanguage(st, code, director); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a deletion of %q: %v", code, err)
		}
	}

	brand := BrandSave{Brand: Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F26B1D", Language: "de"}, New: true}
	if err := SaveBrand(st, brand, director); err != nil {
		t.Fatal(err)
	}
	var no *Refused
	if err := DeleteLanguage(st, "de", director); !errors.As(err, &no) || no.Msg != "still used by: acme" {
		t.Errorf("a language in use: %v", err)
	}
	if err := DeleteLanguage(st, "pt-br", director); err != nil {
		t.Error(err)
	}
	if codes() != "de" {
		t.Errorf("left: %s", codes())
	}
	// one that a stop left in no commit goes without one: git has none
	head, _ := gitrepo.ReadHead(r.Dir)
	if err := os.WriteFile(filepath.Join(LanguagesDir(r.Dir), "it.yaml"), short, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteLanguage(st, "it", director); err != nil || codes() != "de" {
		t.Errorf("a deletion of one in no commit: %v, left: %s", err, codes())
	}
	if now, _ := gitrepo.ReadHead(r.Dir); now != head {
		t.Error("a deletion of one in no commit made a commit")
	}
	// a brand that does not read may be in it
	if err := os.WriteFile(filepath.Join(BrandsDir(r.Dir), "broken.yaml"), []byte("x: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveLanguage(st, "nl.yaml", nil, director); err != nil {
		t.Fatalf("an empty file: %v", err)
	}
	if err := DeleteLanguage(st, "nl", director); !errors.As(err, &no) || !strings.HasPrefix(no.Msg, "broken.yaml: ") {
		t.Errorf("beside a brand that does not read: %v", err)
	}
}

// An uploaded template or script takes the place of a file its own exporter
// named before, also of one it shares, and never that of another exporter's.
func TestExporterFileOfAnother(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), nil)
	director := config.User{Username: "dan", Role: "director"}
	folder := filepath.Join(r.Dir, ".yars", "exporters")
	word := func(id, template string) Exporter {
		return Exporter{ID: id, Name: id, Type: "pandoc", Format: "docx", Template: template, Statuses: []string{"complete"}}
	}
	has := func(when, name, body string) {
		t.Helper()
		if b, err := os.ReadFile(filepath.Join(folder, name)); err != nil || string(b) != body {
			t.Errorf("%s: %s holds %q %v, want %q", when, name, b, err, body)
		}
	}
	refused := func(when string, prev *Exporter, ex Exporter, says string) {
		t.Helper()
		var no *Refused
		if err := SaveExporter(st, prev, ex, []byte("new"), director); !errors.As(err, &no) || no.Msg != says {
			t.Errorf("%s: %v, want %q", when, err, says)
		}
	}
	saved := func(when string, prev *Exporter, ex Exporter, own string) {
		t.Helper()
		var b []byte
		if own != "" {
			b = []byte(own)
		}
		if err := SaveExporter(st, prev, ex, b, director); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
	}
	a, b := word("client-a", "report.docx"), word("client-b", "b.docx")
	saved("the first", nil, a, "of a")
	refused("a new exporter", nil, word("client-b", "report.docx"), "report.docx is used by: client-a")
	saved("under its own name", nil, b, "of b")
	refused("in place of its own file", &b, word("client-b", "report.docx"), "report.docx is used by: client-a")
	script := Exporter{ID: "sum", Name: "sum", Type: "script", Script: "report.docx", Extension: "csv", Statuses: []string{"complete"}}
	refused("a script", nil, script, "report.docx is used by: client-a")
	has("after the refusals", "report.docx", "of a")
	has("after the refusals", "b.docx", "of b")

	shares := word("client-c", "report.docx")
	saved("the name alone", nil, shares, "")
	saved("a file two name, sent by one of them", &shares, shares, "of c")
	has("renewed", "report.docx", "of c")
	refused("a file two name", &b, word("client-b", "report.docx"), "report.docx is used by: client-a, client-c")

	// what it names now counts, not what it named when its page was opened
	e, e2 := word("client-e", "e.docx"), word("client-e", "e2.docx")
	saved("another one", nil, e, "of e")
	saved("with another file", &e, e2, "of e again")
	saved("under the name it left", nil, word("client-f", "e.docx"), "of f")
	refused("from an older page", &e, e, "e.docx is used by: client-f")
	has("from an older page", "e.docx", "of f")
	saved("a new file from an older page", &e, word("client-e", "e3.docx"), "of e, the third")
	if _, err := os.Stat(filepath.Join(folder, "e2.docx")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file it named until then stays: %v", err)
	}

	// one that does not read may name the file
	if err := os.WriteFile(filepath.Join(folder, "broken.yaml"), []byte("template: old.docx\nx: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "old.docx"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var no *Refused
	if err := SaveExporter(st, nil, word("client-d", "old.docx"), []byte("new"), director); !errors.As(err, &no) || !strings.HasPrefix(no.Msg, "broken.yaml: ") {
		t.Errorf("beside one that does not read: %v", err)
	}
	has("beside one that does not read", "old.docx", "old")
	saved("a new file beside it", nil, word("client-d", "d.docx"), "of d")
	saved("its own file beside it", &a, a, "of a again")
}

// A stop before the commit of a new brand or exporter leaves its logo, script or
// template in no commit too. Save puts all of it into git as the cut-off save
// would have, the next Save finds nothing to do, and Delete takes all of it.
// Without a Save first, Delete and a Save with another file, or none, do too.
func TestSaveWithOwnFileInNoCommit(t *testing.T) {
	director := config.User{Username: "dan", Role: "director"}
	logo := logoPNG(t, 30, 8)
	brand := Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F26B1D"}
	sum := Exporter{ID: "sum", Name: "Sum", Type: "script", Script: "sum.sh", Extension: "csv", Statuses: []string{"complete"}}
	firm := Exporter{ID: "firm", Name: "Firm", Type: "pandoc", Format: "docx", Template: "firm.docx", Statuses: []string{"complete"}}
	exporter := func(prev *Exporter, ex Exporter, own []byte) func(*store.Store) error {
		return func(st *store.Store) error { return SaveExporter(st, prev, ex, own, director) }
	}
	withLogo := func(no bool) func(*store.Store) error {
		return func(st *store.Store) error {
			text, err := os.ReadFile(filepath.Join(BrandsDir(st.Repo().Dir), "acme.yaml"))
			if err != nil {
				return err
			}
			return SaveBrand(st, BrandSave{Brand: brand, NoLogo: no, Base: BrandHash(text, logo)}, director)
		}
	}
	sum2, firm2 := sum, firm
	sum2.Script, firm2.Template = "sum2.sh", "firm2.docx"
	for _, c := range []struct {
		name, folder             string
		first, save, drop, other func(st *store.Store) error
		others                   string // what git has after other
	}{
		{"a brand", ".yars/brands/", func(st *store.Store) error {
			b := brand
			b.Logo = logo
			return SaveBrand(st, BrandSave{Brand: b, New: true}, director)
		}, withLogo(false), func(st *store.Store) error { return DeleteBrand(st, "acme", director) },
			withLogo(true), "acme.yaml"},
		{"a script", ".yars/exporters/", exporter(nil, sum, []byte("#!/bin/sh\n")), exporter(&sum, sum, nil),
			func(st *store.Store) error { return DeleteExporter(st, "sum", director) },
			exporter(&sum, sum2, []byte("#!/bin/sh\necho\n")), "sum.yaml sum2.sh"},
		{"a template", ".yars/exporters/", exporter(nil, firm, []byte("PK")), exporter(&firm, firm, nil),
			func(st *store.Store) error { return DeleteExporter(st, "firm", director) },
			exporter(&firm, firm2, []byte("PK2")), "firm.yaml firm2.docx"},
	} {
		t.Run(c.name, func(t *testing.T) {
			there, err := gitrepo.Init(t.TempDir()) // where the save was not cut off
			if err != nil {
				t.Fatal(err)
			}
			if err := c.first(store.New(there, config.Default(), nil)); err != nil {
				t.Fatal(err)
			}
			cutOff := func() (*store.Store, *gitrepo.Repo) {
				t.Helper()
				r, err := gitrepo.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := os.CopyFS(filepath.Join(r.Dir, c.folder), os.DirFS(filepath.Join(there.Dir, c.folder))); err != nil {
					t.Fatal(err)
				}
				return store.New(r, config.Default(), nil), r
			}
			inNoCommit := func(r *gitrepo.Repo) string {
				return testgit.Run(t, r.Dir, "status", "--porcelain", "-uall", ".yars")
			}
			st, r := cutOff()
			if err := c.drop(st); err != nil || inNoCommit(r) != "" {
				t.Errorf("deleted at once: %v, left:\n%s", err, inNoCommit(r))
			}
			if n := testgit.Run(t, r.Dir, "rev-list", "--count", "--all"); n != "0" {
				t.Errorf("deleted at once: %s commits", n)
			}
			st, r = cutOff()
			if err := c.other(st); err != nil {
				t.Fatalf("with another file at once: %v", err)
			}
			if got := strings.ReplaceAll(testgit.Run(t, r.Dir, "ls-tree", "-r", "--name-only", "HEAD", c.folder), c.folder, ""); strings.Join(strings.Fields(got), " ") != c.others || inNoCommit(r) != "" {
				t.Errorf("with another file at once git has:\n%s\nand in no commit:\n%s", got, inNoCommit(r))
			}

			st, r = cutOff()
			files := func(r *gitrepo.Repo) string { return testgit.Run(t, r.Dir, "ls-tree", "-r", "HEAD", c.folder) }
			if err := c.save(st); err != nil {
				t.Fatal(err)
			}
			if got, want := files(r), files(there); got != want || strings.Count(want, "\n") != 1 {
				t.Errorf("after Save git has:\n%s\nwant:\n%s", got, want)
			}
			head, _ := gitrepo.ReadHead(r.Dir)
			if err := c.save(st); err != nil {
				t.Error(err)
			}
			if now, _ := gitrepo.ReadHead(r.Dir); now != head {
				t.Error("a second Save made a commit")
			}
			if err := c.drop(st); err != nil {
				t.Errorf("deleted: %v", err)
			}
			if got := files(r) + testgit.Run(t, r.Dir, "status", "--porcelain", ".yars"); got != "" {
				t.Errorf("after Delete git has:\n%s", got)
			}
		})
	}
}

// A new brand without a logo does not delete a picture of its name that is in no
// commit: somebody may have put it there, and no copy would be left. With the
// logo uploaded it is saved. A picture that git has goes in the brand's commit.
func TestNewBrandBesideALogo(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, director := store.New(r, config.Default(), nil), config.User{Username: "dan", Role: "director"}
	dir, logo := BrandsDir(r.Dir), logoPNG(t, 30, 8)
	if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, "acme.png"), logo, 0o600)); err != nil {
		t.Fatal(err)
	}
	inGit := func() string {
		return strings.Join(strings.Fields(testgit.Run(t, r.Dir, "ls-tree", "-r", "--name-only", "HEAD")), " ")
	}
	brand := BrandSave{Brand: Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F26B1D"}, New: true}
	var no *Refused
	if err := SaveBrand(st, brand, director); !errors.As(err, &no) || no.Msg != "acme.png is in the brands folder already" {
		t.Errorf("without the logo: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "acme.png")); err != nil || string(b) != string(logo) {
		t.Errorf("the picture is another one, or gone: %v", err)
	}
	brand.Logo = logo
	if err := SaveBrand(st, brand, director); err != nil {
		t.Fatalf("with the logo: %v", err)
	}
	if got := inGit(); got != ".yars/brands/acme.png .yars/brands/acme.yaml" {
		t.Errorf("git has %s", got)
	}

	if err := errors.Join(os.Remove(filepath.Join(dir, "acme.yaml")), r.Commit([]string{brandsRel + "acme.yaml"}, "by hand", director.GitAuthor())); err != nil {
		t.Fatal(err)
	}
	brand.Logo = nil
	if err := SaveBrand(st, brand, director); err != nil {
		t.Errorf("beside a picture that git has: %v", err)
	}
	if got := inGit(); got != ".yars/brands/acme.yaml" {
		t.Errorf("beside a picture that git has, it now has %s", got)
	}
}

// A script or a template goes into the folder with the exporter it is uploaded
// for, in one commit, and out of it when no exporter names it any more.
func TestExporterOwnFile(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), nil)
	director := config.User{Username: "dan", Role: "director"}
	files := func() string {
		return testgit.Run(t, r.Dir, "ls-tree", "--format=%(objectmode) %(path)", "HEAD", ".yars/exporters/")
	}
	script := func(id, name string) Exporter {
		return Exporter{ID: id, Name: id, Type: "script", Script: name, Extension: "csv", Statuses: []string{"complete"}}
	}
	save := func(prev *Exporter, ex Exporter, data []byte) error {
		t.Helper()
		was := testgit.Run(t, r.Dir, "rev-list", "--count", "--all")
		err := SaveExporter(st, prev, ex, data, director)
		now := testgit.Run(t, r.Dir, "rev-list", "--count", "--all")
		if (err != nil) != (was == now) {
			t.Errorf("%s: %v, and %s commits after %s", ex.ID, err, now, was)
		}
		return err
	}
	want := func(when string, list ...string) {
		t.Helper()
		if got := files(); got != strings.Join(list, "\n") {
			t.Errorf("%s:\n%s", when, got)
		}
	}

	a, b := script("a", "sum.sh"), script("b", "sum.sh")
	if err := save(nil, a, []byte("#!/bin/sh\n")); err != nil {
		t.Fatal(err)
	}
	want("a script", "100644 .yars/exporters/a.yaml", "100755 .yars/exporters/sum.sh")
	if err := save(nil, b, nil); err != nil {
		t.Fatal(err)
	}
	a2 := script("a", "new.sh")
	if err := save(&a, a2, []byte("#!/bin/sh\necho\n")); err != nil {
		t.Fatal(err)
	}
	want("another script, the old one in use", "100644 .yars/exporters/a.yaml", "100644 .yars/exporters/b.yaml", "100755 .yars/exporters/new.sh", "100755 .yars/exporters/sum.sh")
	if err := DeleteExporter(st, "b", director); err != nil {
		t.Fatal(err)
	}
	want("its last exporter deleted", "100644 .yars/exporters/a.yaml", "100755 .yars/exporters/new.sh")

	doc := Exporter{ID: "a", Name: "a", Type: "pandoc", Format: "docx", Template: "firm.docx", Statuses: []string{"complete"}}
	if err := save(&a2, doc, []byte("PK")); err != nil {
		t.Fatal(err)
	}
	want("a script turned into a document", "100644 .yars/exporters/a.yaml", "100644 .yars/exporters/firm.docx")

	// an exporter that does not read may name the file
	if err := st.EditSettings("x", director, func(func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		return []store.SettingsFile{{Path: ".yars/exporters/broken.yaml", Data: []byte("template: firm.docx\nx: [\n")}}, nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	plain := doc
	plain.Template = ""
	if err := save(&doc, plain, nil); err != nil {
		t.Fatal(err)
	}
	want("beside a broken one", "100644 .yars/exporters/a.yaml", "100644 .yars/exporters/broken.yaml", "100644 .yars/exporters/firm.docx")

	for _, name := range []string{"", "..", "../x.sh", "lib/x.sh", ".hidden", "a.yaml", "b.yml", "a b.sh"} {
		var no *Refused
		if err := save(nil, script("c", name), []byte("x")); !errors.As(err, &no) {
			t.Errorf("a script %q: %v", name, err)
		}
	}
	// nor is a file of another kind of exporter taken
	html := Exporter{ID: "c", Name: "c", Type: "confluence", Statuses: []string{"complete"}}
	var no *Refused
	if err := save(nil, html, []byte("x")); !errors.As(err, &no) {
		t.Errorf("a file for a Confluence page: %v", err)
	}
	// a name that leads out of the folder removes nothing
	if err := os.WriteFile(filepath.Join(r.Dir, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{"keep.txt"}, "keep", director.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	out := script("c", "../../keep.txt")
	if err := save(nil, out, nil); err != nil {
		t.Fatal(err)
	}
	if err := DeleteExporter(st, "c", director); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.Dir, "keep.txt")); err != nil {
		t.Error(err)
	}
}
