package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/export"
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
}

// yars export prints the engagement's brand in a PDF, and makes none when the
// brand is missing. A destination that prints no brand goes on.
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
	if code, got, err := run("confluence", "brand: gone\n"); code != 0 || err != nil || got == "" {
		t.Errorf("a destination that prints no brand: code %d err %v\n%s", code, err, got)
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
