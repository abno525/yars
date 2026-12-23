package main

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

const acmeBrand = "name: ACME Security\ncover: \"#102A43\"\naccent: \"#F2C230\"\nclassification: ACME RESTRICTED\n"

// brandData is exportFixture with the brand acme.
func brandData(t *testing.T) string {
	t.Helper()
	dir := exportFixture(t)
	if err := os.MkdirAll(export.BrandsDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(export.BrandsDir(dir), "acme.yaml"), acmeBrand)
	return dir
}

// The hook opens the brand an engagement is pushed with among the server's:
// the engagement's own repository holds none.
func TestHookBrand(t *testing.T) {
	dir := brandData(t)
	brand := func(id string) func(string) {
		return func(c string) { appendFile(t, filepath.Join(c, "engagement.yaml"), "brand: "+id+"\n") }
	}
	if code, out := hookPush(t, dir, "acme", "dora", brand("gone")); code != 1 || !strings.Contains(out, " engagement.yaml: brand gone: .yars/brands/gone.yaml not found\n") {
		t.Errorf("a brand that is not there: code %d\n%s", code, out)
	}
	if code, out := hookPush(t, dir, "acme", "dora", brand("acme")); code != 0 {
		t.Errorf("a brand that is there: code %d\n%s", code, out)
	}
	// one that would refuse every report is refused too
	writeTestFile(t, filepath.Join(export.BrandsDir(dir), "german.yaml"), acmeBrand+"language: de\n")
	german := func(c string) {
		writeTestFile(t, filepath.Join(c, "engagement.yaml"), "name: ACME\ntype: pentest\nbrand: german\n")
	}
	if code, out := hookPush(t, dir, "acme", "dora", german); code != 1 || !strings.Contains(out, " engagement.yaml: brand german: language de: .yars/languages/de.yaml not found\n") {
		t.Errorf("a brand whose language is not there: code %d\n%s", code, out)
	}
	languageIn(t, dir, "de", "")
	if code, out := hookPush(t, dir, "acme", "dora", german); code != 0 {
		t.Errorf("a brand whose language is there: code %d\n%s", code, out)
	}
}

// yars export prints the pictures of the report sections.
func TestExportCLIReportPicture(t *testing.T) {
	dir := exportFixture(t)
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var pic bytes.Buffer
	if err := png.Encode(&pic, image.NewGray(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	st, a := store.New(r, config.Default(), nil), gitrepo.Author{Name: "t", Email: "t@t"}
	name, err := st.AddReportAttachment("acme", "shot.png", pic.Bytes(), a)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateReportSection("acme", "Scope", "![shot](attachments/"+name+")", "", a); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "r.html")
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme", "F-001"}, io.Discard); code != 0 || err != nil {
		t.Fatalf("code %d err %v", code, err)
	}
	b, _ := os.ReadFile(out)
	if want := `src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(pic.Bytes()) + `" alt="shot"`; !strings.Contains(string(b), want) {
		t.Fatalf("the report:\n%s", b)
	}
}

// yars export puts the report sections that config.yaml names as appendices
// after the findings.
func TestExportCLIAppendix(t *testing.T) {
	dir := exportFixture(t)
	writeTestFile(t, filepath.Join(dir, ".yars", "config.yaml"), "report_sections: [Summary, Tools]\nappendices: [Tools]\n")
	r, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, a := store.New(r, config.Default(), nil), gitrepo.Author{Name: "t", Email: "t@t"}
	if err := st.UpdateReportSection("acme", "Tools", "nmap", "", a); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "r.html")
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme", "F-001"}, io.Discard); code != 0 || err != nil {
		t.Fatalf("code %d err %v", code, err)
	}
	b, _ := os.ReadFile(out)
	finding, appendix := strings.Index(string(b), "<h1>1 SQL injection</h1>"), strings.Index(string(b), "<h1>Appendix A · Tools</h1>\n<p>nmap</p>")
	if finding < 0 || appendix < finding {
		t.Fatalf("the finding at %d, the appendix at %d:\n%s", finding, appendix, b)
	}
}

// yars export prints the engagement's brand in a PDF, and makes none when the
// brand is missing. No other report is made without it: all are in its language.
func TestExportCLIBrand(t *testing.T) {
	dir := brandData(t)
	writeTestFile(t, filepath.Join(dir, ".yars", "exporters", "pdf.yaml"), "name: PDF\ntype: pandoc\nformat: pdf\n")
	// a pandoc that writes its arguments as the document
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "pandoc"), []byte("#!/bin/sh\nall=\"$*\"\nwhile [ \"$1\" != -o ]; do shift; done\necho \"$all\" > \"$2\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	yml := filepath.Join(dir, "engagements", "acme", "engagement.yaml")
	plain, err := os.ReadFile(yml)
	if err != nil {
		t.Fatal(err)
	}
	run := func(dest, brand string) (int, string, error) {
		t.Helper()
		writeTestFile(t, yml, string(plain)+brand)
		out := filepath.Join(t.TempDir(), "r")
		var log bytes.Buffer
		code, err := cmdExport([]string{"--data", dir, "--exporter", dest, "--out", out, "acme", "F-001"}, &log)
		b, _ := os.ReadFile(out)
		return code, string(b), err
	}

	if code, got, err := run("pdf", "brand: acme\n"); code != 0 || err != nil || !strings.Contains(got, "classification=ACME RESTRICTED") {
		t.Errorf("the engagement's brand: code %d err %v\n%s", code, err, got)
	}
	if code, got, err := run("pdf", "brand: gone\n"); code != 1 || err == nil || err.Error() != "brand gone: .yars/brands/gone.yaml not found" || got != "" {
		t.Errorf("a brand that is not there: code %d err %v\n%s", code, err, got)
	}
	if code, got, err := run("confluence", "brand: gone\n"); code != 1 || err == nil || err.Error() != "brand gone: .yars/brands/gone.yaml not found" || got != "" {
		t.Errorf("a page in no language: code %d err %v\n%s", code, err, got)
	}
	// the words of the brand's language
	if err := os.MkdirAll(export.LanguagesDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(export.LanguagesDir(dir), "de.yaml"), "finding.severity: Schweregrad\n")
	writeTestFile(t, filepath.Join(export.BrandsDir(dir), "german.yaml"), acmeBrand+"language: de\n")
	if code, got, err := run("confluence", "brand: german\n"); code != 0 || err != nil || !strings.Contains(got, `<html lang="de">`) || !strings.Contains(got, "<th>Schweregrad</th>") {
		t.Errorf("a brand in German: code %d err %v\n%s", code, err, got)
	}
	// without a key: the brand "default", when there is one
	if code, got, err := run("pdf", ""); code != 0 || err != nil || !strings.Contains(got, "classification=CONFIDENTIAL") {
		t.Errorf("no brand: code %d err %v\n%s", code, err, got)
	}
	writeTestFile(t, filepath.Join(export.BrandsDir(dir), "default.yaml"), strings.Replace(acmeBrand, "ACME RESTRICTED", "INTERNAL", 1))
	if code, got, err := run("pdf", ""); code != 0 || err != nil || !strings.Contains(got, "classification=INTERNAL") {
		t.Errorf("the default brand: code %d err %v\n%s", code, err, got)
	}
}
