package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
)

// checkData is a data folder with its database and one engagement, acme,
// holding one finding.
func checkData(t *testing.T) string {
	t.Helper()
	keepUmask(t)
	dir := t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), nil)
	a := gitrepo.Author{Name: "t", Email: "t@t"}
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateFinding("acme", "SQL injection", a); err != nil {
		t.Fatal(err)
	}
	return dir
}

// tree is every path under dir with its size and time.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		lines = append(lines, fmt.Sprintf("%s %d %d %v", rel, info.Size(), info.ModTime().UnixNano(), info.Mode()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// rawDB opens the data folder's database file without migrating it.
func rawDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	s, err := sql.Open("sqlite", db.Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// issuedIn keeps version 0.1 of acme's report in the data folder and returns
// the folder of its file.
func issuedIn(t *testing.T, dir string) string {
	t.Helper()
	d, err := db.Open(db.Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.New(r, config.Default(), d).AddIssue(t.Context(), store.NewIssue{Eng: "acme", Version: "0.1", Status: store.IssueDraft, Note: "First draft",
		Filename: "acme-0.1-draft.pdf", Data: []byte("%PDF-1.7 one"), At: time.Now()}, config.User{Username: "dora", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, ".yars", "issued", "acme")
}

// A clean data folder: exit 0 and the summary, and the folder is as it was,
// to the size and time of every file. An issued report with its file is
// clean, and so is what a crash left of one that was being written.
func TestCheckClean(t *testing.T) {
	dir := checkData(t)
	writeTestFile(t, filepath.Join(issuedIn(t, dir), ".0.2.pdf.yars-tmp"), "%PDF")
	before := tree(t, dir)
	code, out, errOut := yars(t, "", "check", "--data", dir)
	if code != 0 || !strings.HasSuffix(out, "yars check: no problems\n") || errOut != "" {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if after := tree(t, dir); after != before {
		t.Fatalf("the check changed the folder:\n%s", treeDiff(before, after))
	}
}

// dropEngagement deletes acme's folder, as an operator does.
func dropEngagement(t *testing.T, dir string) {
	t.Helper()
	gitT(t, dir, "rm", "-rqf", "engagements/acme")
	if err := os.RemoveAll(filepath.Join(dir, "engagements", "acme")); err != nil {
		t.Fatal(err)
	}
	gitT(t, dir, "commit", "-qm", "acme is deleted")
}

// An engagement that was deleted with its issued reports is no problem for
// ever: its rows have nothing left that could be put right.
func TestCheckDeletedEngagement(t *testing.T) {
	dir := checkData(t)
	if err := os.RemoveAll(issuedIn(t, dir)); err != nil {
		t.Fatal(err)
	}
	dropEngagement(t, dir)
	if code, out, errOut := yars(t, "", "check", "--data", dir); code != 0 || !strings.HasSuffix(out, "yars check: no problems\n") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
}

// treeDiff is the lines of one tree that the other lacks.
func treeDiff(before, after string) string {
	var out []string
	b, a := strings.Split(before, "\n"), strings.Split(after, "\n")
	for _, l := range b {
		if !slices.Contains(a, l) {
			out = append(out, "- "+l)
		}
	}
	for _, l := range a {
		if !slices.Contains(b, l) {
			out = append(out, "+ "+l)
		}
	}
	return strings.Join(out, "\n")
}

// Each kind of problem is one line that names it, and the exit code is 1.
func TestCheckFindsEachKind(t *testing.T) {
	for _, c := range []struct {
		name  string
		spoil func(t *testing.T, dir string)
		want  string
	}{
		{"config", func(t *testing.T, dir string) {
			appendFile(t, config.ConfigPath(dir), "base-url: https://x.example\n")
		}, "config: "},
		{"an appendix that is no report section", func(t *testing.T, dir string) {
			b, err := os.ReadFile(config.ConfigPath(dir))
			if err != nil || !bytes.Contains(b, []byte("\nappendices: []\n")) {
				t.Fatalf("%v\n%s", err, b)
			}
			writeTestFile(t, config.ConfigPath(dir), strings.Replace(string(b), "\nappendices: []\n", "\nappendices: [Tols]\n", 1))
		}, `config: Appendices: "Tols" is not a report section`},
		{"schema newer", func(t *testing.T, dir string) {
			if _, err := rawDB(t, dir).Exec(fmt.Sprintf("PRAGMA user_version = %d", db.SchemaVersion+1)); err != nil {
				t.Fatal(err)
			}
		}, fmt.Sprintf("database: database schema %d is newer than this yars", db.SchemaVersion+1)},
		{"unknown migration", func(t *testing.T, dir string) {
			if _, err := rawDB(t, dir).Exec("INSERT INTO schema_migrations (name, applied) VALUES ('999-from-elsewhere', '2026-11-30T12:00:00Z')"); err != nil {
				t.Fatal(err)
			}
		}, `database: database has migration "999-from-elsewhere"`},
		{"workflow", func(t *testing.T, dir string) {
			if _, err := rawDB(t, dir).Exec("INSERT INTO server_settings (key, value) VALUES ('workflow', 'simple')"); err != nil {
				t.Fatal(err)
			}
		}, "database: config.yaml says workflow standard but this data folder was set up with simple"},
		{"broken repository", func(t *testing.T, dir string) {
			repo := filepath.Join(dir, "engagements", "acme")
			blob := testgit.Run(t, repo, "rev-parse", "HEAD:findings/F-001-sql-injection/finding.md")
			if err := os.Remove(filepath.Join(repo, ".git", "objects", blob[:2], blob[2:])); err != nil {
				t.Fatal(err)
			}
		}, "git engagements/acme: "},
		{"no repository", func(t *testing.T, dir string) {
			if err := os.MkdirAll(filepath.Join(dir, "engagements", "loose", "findings"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "data folder: run yars migrate: engagements/loose (not its own repository yet)"},
		{"rules", func(t *testing.T, dir string) {
			os.MkdirAll(filepath.Join(dir, ".yars", "rules"), 0o700)
			writeTestFile(t, filepath.Join(dir, ".yars", "rules", "bad.yaml"), "- id: x\n  levle: error\n")
		}, "rules: rule invalid (bad.yaml)"},
		{"destinations", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, ".yars", "exporters", "broken.yaml"), "name: Broken\ntype: nope\n")
		}, "destinations: broken.yaml"},
		{"data destination", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, ".yars", "exporters", "data.yaml"), "name: Data\ntype: data\nformat: xml\n")
		}, `destinations: data.yaml: unknown data format "xml"`},
		{"brands", func(t *testing.T, dir string) {
			os.MkdirAll(export.BrandsDir(dir), 0o700)
			writeTestFile(t, filepath.Join(export.BrandsDir(dir), "broken.yaml"), "name: Broken\ncover: #102A43\naccent: \"#F2C230\"\n")
		}, `brands: broken.yaml: cover: write it in quotes, like "#102A43"`},
		{"a logo that is cut off", func(t *testing.T, dir string) {
			os.MkdirAll(export.BrandsDir(dir), 0o700)
			writeTestFile(t, filepath.Join(export.BrandsDir(dir), "acme.yaml"), acmeBrand)
			var b bytes.Buffer
			if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, 30, 8))); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(export.BrandsDir(dir), "acme.png"), b.String()[:b.Len()-16])
		}, "brands: acme.png: logo: cannot be read as a PNG"},
		{"an engagement's brand", func(t *testing.T, dir string) {
			appendFile(t, filepath.Join(dir, "engagements", "acme", "engagement.yaml"), "brand: x\n")
		}, "engagement acme: brand x: .yars/brands/x.yaml not found"},
		{"a language", func(t *testing.T, dir string) {
			languageIn(t, dir, "de", "chapter.scop: Umfang\n")
		}, "languages: de.yaml: chapter.scop: there is no such word"},
		{"a brand's language that is broken", func(t *testing.T, dir string) {
			languageIn(t, dir, "de", "chapter.scop: Umfang\n")
			os.MkdirAll(export.BrandsDir(dir), 0o700)
			writeTestFile(t, filepath.Join(export.BrandsDir(dir), "default.yaml"), acmeBrand+"language: de\n")
		}, "languages: de.yaml: chapter.scop: there is no such word"},
		{"a brand's language that is not there", func(t *testing.T, dir string) {
			os.MkdirAll(export.BrandsDir(dir), 0o700)
			writeTestFile(t, filepath.Join(export.BrandsDir(dir), "default.yaml"), acmeBrand+"language: de\n")
		}, "brands: default.yaml: language: there is no .yars/languages/de.yaml"},
		{"an engagement's risk", func(t *testing.T, dir string) {
			appendFile(t, filepath.Join(dir, "engagements", "acme", "engagement.yaml"), "risk: extreme\n")
		}, `engagement acme: risk "extreme" is no severity`},
		{"an engagement's order", func(t *testing.T, dir string) {
			writeOrder(t, dir, "findings:\n  - F-001\n  - F-001\n")
		}, "engagement acme: report/order.yaml: F-001 is there twice"},
		{"a finding that cannot be read", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "engagements", "acme", "findings", "F-001-sql-injection", "finding.md"), "---\nid: F-001\nseverity: [high\n---\n")
		}, "engagement acme: F-001 cannot be read: yaml: line "},
		// the reason without what the parser quotes of the finding, in one line
		{"a finding with a wrong value", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "engagements", "acme", "findings", "F-001-sql-injection", "finding.md"), "---\nid: F-001\nassets: marker7q\n---\n")
		}, "engagement acme: F-001 cannot be read: yaml: unmarshal errors: line 2: cannot unmarshal !!str `-` into []finding.Asset\n"},
		// one line for the engagement: its findings are not looked at
		{"an engagement that cannot be read", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "engagements", "acme", "engagement.yaml"), "name: *marker7q\n")
			writeTestFile(t, filepath.Join(dir, "engagements", "acme", "findings", "F-001-sql-injection", "finding.md"), "no front matter\n")
		}, "engagement acme: engagement.yaml cannot be read: yaml: unknown anchor '-' referenced\n"},
		{"an engagement without its file", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "engagements", "acme", "engagement.yaml")); err != nil {
				t.Fatal(err)
			}
		}, "engagement acme: engagement.yaml is missing\n"},
		// neither its name nor its path is written: a hand made it, of a title
		{"a finding in a folder without an ID", func(t *testing.T, dir string) {
			p := filepath.Join(dir, "engagements", "acme", "findings", "marker7q")
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "README.md"), filepath.Join(p, "finding.md")); err != nil {
				t.Fatal(err)
			}
		}, "engagement acme: a finding whose folder has no ID cannot be read: path escapes from parent\n"},
		{"an engagement's targets", func(t *testing.T, dir string) {
			writeScope(t, dir, "targets: marker7q\n")
		}, "engagement acme: report/scope.yaml does not load; change it on the server\n"},
		{"an engagement's test coverage", func(t *testing.T, dir string) {
			writeCoverage(t, dir, "tests: marker7q\n")
		}, "engagement acme: report/coverage.yaml does not load; change it on the server\n"},
		{"legacy files", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, ".yars", "users.yaml"), "[]\n")
		}, "data folder: run yars migrate: .yars/users.yaml"},
		{"no database", func(t *testing.T, dir string) {
			old, _ := filepath.Glob(db.Path(dir) + "*")
			for _, p := range old {
				os.Remove(p)
			}
		}, "database: .yars/yars.db is missing"},
		{"an issued report without its file", func(t *testing.T, dir string) {
			if err := os.RemoveAll(issuedIn(t, dir)); err != nil {
				t.Fatal(err)
			}
		}, "database: issued report acme 0.1: the file is missing\n"},
		{"an issued report that was changed", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(issuedIn(t, dir), "0.1.pdf"), "%PDF-1.7 two") // as long
		}, "database: issued report acme 0.1: the file was changed\n"},
		{"a link in an issued report's place", func(t *testing.T, dir string) {
			p := filepath.Join(issuedIn(t, dir), "0.1.pdf")
			if err := errors.Join(os.Rename(p, filepath.Join(dir, "engagements", "same.pdf")), os.Symlink(filepath.Join(dir, "engagements", "same.pdf"), p)); err != nil {
				t.Fatal(err)
			}
		}, "database: issued report acme 0.1: "},
		{"an issued report that outlived its engagement", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(issuedIn(t, dir), "0.1.pdf"), "%PDF-1.7 two")
			dropEngagement(t, dir)
		}, "database: issued report acme 0.1: the file was changed\n"},
		{"an issued report without a record", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(issuedIn(t, dir), "0.3.pdf"), "%PDF")
		}, "database: issued report acme/0.3.pdf has no record\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := checkData(t)
			c.spoil(t, dir)
			code, out, _ := yars(t, "", "check", "--data", dir)
			if code != 1 || !strings.Contains(out, "\n"+c.want) && !strings.HasPrefix(out, c.want) || !strings.Contains(out, "yars check: 1 problem\n") {
				t.Fatalf("exit %d, want a line %q:\n%s", code, c.want, out)
			}
		})
	}
}

// languageIn writes the language code into the data folder.
func languageIn(t *testing.T, dir, code, body string) {
	t.Helper()
	if err := os.MkdirAll(export.LanguagesDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(export.LanguagesDir(dir), code+".yaml"), body)
}

// A word a language does not have is printed in English: that is no problem,
// but a note names the first of them. A language no brand is in has none.
func TestCheckMissingWords(t *testing.T) {
	dir := checkData(t)
	but := func(missing ...export.Word) string {
		body := ""
		for _, k := range export.Keys() {
			if !slices.Contains(missing, k.Key) {
				body += fmt.Sprintf("%s: x\n", k.Key)
			}
		}
		return body
	}
	languageIn(t, dir, "de", but("page.findings", "chapter.scope"))
	languageIn(t, dir, "fr", but("chapter.scope"))
	languageIn(t, dir, "it", "")
	languageIn(t, dir, "nl", but())
	languageIn(t, dir, "es", "")
	if err := os.MkdirAll(export.BrandsDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	for id, code := range map[string]string{"a": "de", "b": "de", "c": "fr", "d": "it", "e": "nl", "f": "en"} {
		writeTestFile(t, filepath.Join(export.BrandsDir(dir), id+".yaml"), acmeBrand+"language: "+code+"\n")
	}
	code, out, _ := yars(t, "", "check", "--data", dir)
	var notes []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "note: language ") {
			notes = append(notes, l)
		}
	}
	want := []string{
		"note: language de: 2 words are missing: chapter.scope, page.findings",
		"note: language fr: 1 word is missing: chapter.scope",
		fmt.Sprintf("note: language it: %d words are missing: cover.pentest, cover.retest, cover.version, cover.testing, cover.date (+%d more)", len(export.Keys()), len(export.Keys())-5),
	}
	if code != 0 || strings.Join(notes, "\n") != strings.Join(want, "\n") {
		t.Errorf("exit %d:\n%s\nwant\n%s", code, out, strings.Join(want, "\n"))
	}
}

// writeOrder writes the order of acme's findings as a hand could.
func writeOrder(t *testing.T, dir, body string) {
	t.Helper()
	p := filepath.Join(dir, "engagements", "acme", "report", "order.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, p, body)
}

// An order may name a finding that is gone: every report skips it.
func TestCheckOrderWithoutFinding(t *testing.T) {
	dir := checkData(t)
	writeOrder(t, dir, "findings: [F-099, F-001]\n")
	if code, out, _ := yars(t, "", "check", "--data", dir); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// A folder with a git remote and no database is a clone: the check says so,
// in the words of the start that refuses it, and promises no new database.
func TestCheckNamesAClone(t *testing.T) {
	dir := checkData(t)
	gitT(t, dir, "remote", "add", "origin", "https://example.invalid/yars.git")
	for _, p := range []string{db.Path(dir), db.Path(dir) + "-wal", db.Path(dir) + "-shm"} {
		os.Remove(p)
	}
	code, out, _ := yars(t, "", "check", "--data", dir)
	if code != 1 || !strings.Contains(out, "database: "+dir+" is a clone, not the server's data folder") || strings.Contains(out, "the next start makes an empty one") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// A database whose pages are broken is one problem line, whether the open
// fails or integrity_check finds it.
func TestCheckCorruptDatabase(t *testing.T) {
	dir := checkData(t)
	f, err := os.OpenFile(db.Path(dir), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := f.Stat()
	garbage := []byte(strings.Repeat("\xa5", 4096))
	for off := int64(4096); off < info.Size(); off += 8192 {
		f.WriteAt(garbage, off)
	}
	f.Close()
	code, out, _ := yars(t, "", "check", "--data", dir)
	if code != 1 || strings.Count(out, "\ndatabase: ")+boolCount(strings.HasPrefix(out, "database: ")) != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// An older database is no problem: the next start migrates it. The check
// says so in a note. One from before issued reports has no table to hold a
// file against.
func TestCheckPendingMigrationIsANote(t *testing.T) {
	dir := checkData(t)
	issuedIn(t, dir)
	s := rawDB(t, dir)
	for _, q := range []string{"DROP TABLE report_issues", "DROP TABLE template_seen", "DROP TABLE engagement_contacts", "DROP TABLE engagement_accounts",
		"DROP TABLE deleted_engagements", "DELETE FROM schema_migrations WHERE name >= '039'", "PRAGMA user_version = 38"} {
		if _, err := s.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	code, out, _ := yars(t, "", "check", "--data", dir)
	if code != 0 || !strings.Contains(out, fmt.Sprintf("note: database schema 38; the next start runs %d migrations\n", db.SchemaVersion-38)) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// olderSchema makes dir's database one from before two-factor login: one
// migration is to come.
func olderSchema(t *testing.T, dir string) {
	t.Helper()
	s := rawDB(t, dir)
	for _, q := range []string{"DROP TABLE recovery_codes", "DROP TABLE two_factor", "DELETE FROM schema_migrations WHERE name LIKE '%-two-factor'",
		fmt.Sprintf("PRAGMA user_version = %d", db.SchemaVersion-1)} {
		if _, err := s.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
}

// A database from before two-factor login has no table for it: the check
// reads no account there, so it only says that a migration is to come.
func TestCheckOlderSchema(t *testing.T) {
	dir := checkData(t)
	olderSchema(t, dir)
	code, out, _ := yars(t, "", "check", "--data", dir)
	if code != 0 || !strings.Contains(out, fmt.Sprintf("note: database schema %d; the next start runs 1 migration\n", db.SchemaVersion-1)) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// A usage mistake, a folder that is no data folder and a folder of another
// account exit 2 and check nothing.
func TestCheckUsage(t *testing.T) {
	dir := checkData(t)
	for _, args := range [][]string{{"check", "--nope"}, {"check", "--data", dir, "extra"}, {"check", "--data", t.TempDir()}} {
		if code, out, errOut := yars(t, "", args...); code != 2 || strings.Contains(out, "yars check:") {
			t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
	}
	old := dataOwner
	t.Cleanup(func() { dataOwner = old })
	dataOwner = func(string) (int, bool) { return os.Getuid() + 1, true }
	code, out, errOut := yars(t, "", "check", "--data", dir)
	if code != 2 || !strings.Contains(errOut, "belongs to another account") || strings.Contains(out, "yars check:") {
		t.Fatalf("another account's folder: exit %d\n%s%s", code, out, errOut)
	}
}

// The check runs beside a writer: a transaction the server holds open does
// not hold it, and commits after it.
func TestCheckBesideAWriter(t *testing.T) {
	dir := checkData(t)
	d, err := db.Open(db.Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO server_settings (key, value) VALUES ('check.test', 'held')"); err != nil {
		t.Fatal(err)
	}
	code, out, _ := yars(t, "", "check", "--data", dir)
	if code != 0 {
		t.Fatalf("beside a writer: exit %d\n%s", code, out)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("the writer's commit after the check: %v", err)
	}
}

func appendFile(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func writeTestFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func boolCount(b bool) int {
	if b {
		return 1
	}
	return 0
}
