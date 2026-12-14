package web

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
)

const acmeBrand = "name: ACME Security\ncover: \"#102A43\"\naccent: \"#F2C230\"\nclassification: ACME RESTRICTED\n"

// logoPNG is a logo of w by h pixels.
func logoPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// brands writes files into .yars/brands and commits them, as a push does.
func (e *env) brands(t *testing.T, files map[string]string) {
	t.Helper()
	dir := export.BrandsDir(e.dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, ".yars/brands/"+name)
	}
	if err := e.srv.Store.Repo().Commit(paths, "pushed", gitrepo.Author{Name: "dora", Email: "dora@yars.local"}); err != nil {
		t.Fatal(err)
	}
}

// useBrand makes id the brand of acme ("" for none).
func (e *env) useBrand(t *testing.T, id string) {
	t.Helper()
	eng, err := e.srv.Store.Engagement("acme")
	if err != nil {
		t.Fatal(err)
	}
	eng.Brand = id
	if err := e.srv.Store.UpdateEngagement(eng, wDora); err != nil {
		t.Fatal(err)
	}
}

const brandCSSPath = "/e/acme/export/brand.css"

// The preview shows the engagement's brand as the PDF prints it: its name or
// its logo, its classification, and its colours from a stylesheet of its own.
// An engagement that names no brand shows the brand "default", and YARS's own
// report where there is none.
func TestPreviewBrand(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	preview := func() string {
		t.Helper()
		rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil)
		b := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(b, `<link rel="stylesheet" href="`+brandCSSPath+`">`) {
			t.Fatalf("the preview: %d, its stylesheet linked: %v", rec.Code, strings.Contains(b, brandCSSPath))
		}
		noInline(t, "the preview", b)
		return between(b, `<div class="rp-cover">`, "</p>")
	}
	if c := preview(); !strings.Contains(c, `<span class="rp-brand">YARS</span>`) || strings.Contains(c, "rp-class") || strings.Contains(c, "rp-logo") {
		t.Errorf("without a brand:\n%s", c)
	}
	logo := logoPNG(t, 30, 8)
	e.brands(t, map[string]string{"default.yaml": strings.Replace(acmeBrand, "ACME Security", "The firm", 1), "acme.yaml": acmeBrand, "acme.png": string(logo)})
	if c := preview(); !strings.Contains(c, `<span class="rp-brand">The firm</span>`) || !strings.Contains(c, `<span class="rp-class">ACME RESTRICTED</span>`) || strings.Contains(c, "rp-logo") {
		t.Errorf("the brand default:\n%s", c)
	}
	e.useBrand(t, "acme")
	c := preview()
	for _, want := range []string{`<span class="rp-brand">ACME Security</span>`, `<span class="rp-class">ACME RESTRICTED</span>`,
		`<span class="rp-logo"><img alt="ACME Security" src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(logo) + `"></span>`} {
		if !strings.Contains(c, want) {
			t.Errorf("the brand acme lacks %s:\n%s", want, c)
		}
	}
}

// The preview's colours are the palette the PDF prints in, as variables the
// stylesheet reads with a token of its own behind each. Without a brand there
// are none. They are the engagement's, so its team's.
func TestBrandCSS(t *testing.T) {
	e := setup(t)
	get := func(user string) (int, string) {
		t.Helper()
		rec := e.do(t, user, "GET", brandCSSPath, nil, nil)
		if h := rec.Header(); rec.Code == 200 && (h.Get("Content-Type") != "text/css; charset=utf-8" || h.Get("Cache-Control") != "no-store") {
			t.Errorf("sent as %q, %q", h.Get("Content-Type"), h.Get("Cache-Control"))
		}
		return rec.Code, rec.Body.String()
	}
	if code, css := get("alice"); code != 200 || css != "" {
		t.Errorf("without a brand: %d %q", code, css)
	}
	e.brands(t, map[string]string{"acme.yaml": acmeBrand})
	e.useBrand(t, "acme")
	const want = ".sheet { --rp-cover: #102A43; --rp-accent: #F2C230; --rp-text: #FFFFFF; --rp-faint: #C3CAD0; --rp-rule: #4C5F72; --rp-mark: #F2C230; --rp-ink: #102A43; }\n"
	code, css := get("alice")
	if code != 200 || css != want {
		t.Errorf("the brand acme: %d\n got %q\nwant %q", code, css, want)
	}
	e.useBrand(t, "gone") // the preview is refused: nothing to colour
	if code, css := get("alice"); code != 200 || css != "" {
		t.Errorf("a brand that is not there: %d %q", code, css)
	}

	// the stylesheet reads each, and no other, with a token behind it
	set := map[string]bool{}
	for _, m := range regexp.MustCompile(`(--rp-[\w-]+): #`).FindAllStringSubmatch(want, -1) {
		set[m[1]] = true
	}
	read := map[string]bool{}
	for _, m := range regexp.MustCompile(`var\((--rp-[\w-]+)([^)]*)`).FindAllStringSubmatch(e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String(), -1) {
		read[m[1]] = true
		if !set[m[1]] || !strings.HasPrefix(m[2], ", var(--") {
			t.Errorf("style.css reads %s%s", m[1], m[2])
		}
	}
	if len(set) != 7 || len(read) != len(set) {
		t.Errorf("brand.css sets %v, style.css reads %v", set, read)
	}

	// someone who is not on the team gets what the Export page gives them
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"})
	page := e.do(t, "pen2", "GET", "/e/acme/export", nil, nil)
	if code, css := get("pen2"); code != http.StatusNotFound || code != page.Code || css != page.Body.String() {
		t.Errorf("off the team: %d %q, the Export page %d", code, css, page.Code)
	}
}

// A brand that is named but not there refuses each report that would print
// it, with its ID; no other firm's cover comes in its place, not the brand
// "default" either. What prints no brand is made as before.
func TestMissingBrandRefuses(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.brands(t, map[string]string{"default.yaml": acmeBrand})
	e.useBrand(t, "other")
	const why = "brand other: .yars/brands/other.yaml not found"

	rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(b, `<div class="alertslot"><p class="alert" role="alert" title="`+why+`">`+why+`</p></div>`) || strings.Contains(b, "rp-cover") {
		t.Errorf("the preview: %d\n%s", rec.Code, between(b, `class="alertslot"`, "</div>"))
	}
	e.pressPDF(t, "alice")
	if slot := e.jobEnded(t, "alice"); !strings.Contains(slot, ">failed</span>") || !strings.Contains(slot, ">"+why+"</span>") || strings.Contains(slot, "/export/download/") {
		t.Errorf("the PDF's slot:\n%s", slot)
	}
	download := func(id string) (int, string) {
		t.Helper()
		rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {id}, "finding": {fdir}}, nil)
		return rec.Code, rec.Body.String()
	}
	if code, b := download("full"); code == 200 || !strings.Contains(b, why) {
		t.Errorf("the Full ZIP: %d", code)
	}
	for _, id := range []string{"docx", "zip"} {
		if code, _ := download(id); code != 200 {
			t.Errorf("%s, which prints no brand: %d", id, code)
		}
	}
	if strings.Contains(e.log.Text(), "other.yaml") {
		t.Errorf("the refusal's words are in the log:\n%s", e.log.Text())
	}

	// once the brand is there the next press prints it
	e.brands(t, map[string]string{"other.yaml": strings.Replace(acmeBrand, "ACME Security", "The other firm", 1)})
	e.pressPDF(t, "alice")
	if b := e.do(t, "alice", "GET", jobDownload(t, e.jobEnded(t, "alice")), nil, nil).Body.String(); !strings.Contains(b, `<span class="rp-brand">The other firm</span>`) {
		t.Error("the PDF made after the brand was saved does not print it")
	}
}
