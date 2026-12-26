package web

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"image"
	"image/jpeg"
	"image/png"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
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
	if c := preview(); !strings.Contains(c, `<span class="rp-brand">YARS</span>`) || !strings.Contains(c, `<span class="rp-class">CONFIDENTIAL</span>`) || strings.Contains(c, "rp-logo") {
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
		`<span class="rp-logo"><img alt="ACME Security" height="56" src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(logo) + `"></span>`} {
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
	const want = ".sheet { --rp-cover: #102A43; --rp-accent: #F2C230; --rp-text: #FFFFFF; --rp-faint: #C3CAD0; --rp-rule: #4C5F72; --rp-mark: #F2C230; --rp-ink: #102A43; }\n" +
		".sheet .rp-brand { font-family: var(--sans); font-weight: 700; }\n" // the logo font is YARS's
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
	use := regexp.MustCompile(`var\((--rp-[\w-]+)([^)]*)`)
	for _, decl := range styleSheet(t).uses("--rp-") {
		for _, m := range use.FindAllStringSubmatch(decl, -1) {
			read[m[1]] = true
			if !set[m[1]] || !strings.HasPrefix(m[2], ", var(--") {
				t.Errorf("style.css reads %s%s in %s", m[1], m[2], decl)
			}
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

// A brand that is named but not there refuses each report, with its ID; no
// other firm's cover, language or dates come in its place, not those of the
// brand "default" either.
func TestMissingBrandRefuses(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.brands(t, map[string]string{"default.yaml": acmeBrand})
	e.useBrand(t, "other")
	const why = "brand other: .yars/brands/other.yaml not found"

	rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(b, `<div class="errslot"><p class="error" role="alert" title="`+why+`">`+why+`</p></div>`) || strings.Contains(b, "rp-cover") {
		t.Errorf("the preview: %d\n%s", rec.Code, between(b, `class="errslot"`, "</div>"))
	}
	for _, id := range []string{"pdf", "docx"} {
		if slot := e.made(t, "alice", "download", id); !strings.Contains(slot, ">failed</span>") || !strings.Contains(slot, ">"+why+"</span>") || strings.Contains(slot, "/export/download/") {
			t.Errorf("the slot of the %s:\n%s", id, slot)
		}
	}
	download := func(id string) (int, string) {
		t.Helper()
		rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {id}, "finding": {fdir}}, nil)
		return rec.Code, rec.Body.String()
	}
	for _, id := range []string{"full", "zip"} {
		if code, b := download(id); code == 200 || !strings.Contains(b, why) {
			t.Errorf("the ZIP %s: %d", id, code)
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

const brandsPath = "/e/acme/export/brands"

// brandFields is the brand editor's form for the brand acme; more are keys
// and values that differ.
func brandFields(more ...string) map[string]string {
	f := map[string]string{"id": "acme", "name": "ACME Security", "cover": "#102A43", "accent": "#F2C230", "classification": "ACME RESTRICTED", "page_per_finding": "1"}
	for i := 0; i+1 < len(more); i += 2 {
		f[more[i]] = more[i+1]
	}
	return f
}

// sendBrand posts the brand editor's form, with a logo unless it is nil.
func sendBrand(t *testing.T, e *env, user string, fields map[string]string, logo []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	if logo != nil {
		fw, _ := mw.CreateFormFile("logo", "our logo.png")
		fw.Write(logo)
	}
	mw.Close()
	req := httptest.NewRequest("POST", brandsPath, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks[user]})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// brandsPage is the Brands page dora gets, without the layout.
func brandsPage(t *testing.T, e *env, query string) string {
	t.Helper()
	rec := e.do(t, "dora", "GET", brandsPath+query, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("%s%s: %d", brandsPath, query, rec.Code)
	}
	b := rec.Body.String()
	noInline(t, brandsPath+query, b)
	return between(b, "<main", "</main>")
}

// valueOf is the value of the input name on a page.
func valueOf(b, name string) string {
	m := regexp.MustCompile(` name="` + name + `" value="([^"]*)"`).FindStringSubmatch(b)
	if m == nil {
		return "no input " + name
	}
	return m[1]
}

// brandError is the message in the brand editor's error slot.
func brandError(b string) string {
	m := regexp.MustCompile(`<div class="errslot"><p class="error" title="[^"]*">([^<]*)</p></div>`).FindStringSubmatch(b)
	if m == nil {
		return ""
	}
	return strings.NewReplacer("&#34;", `"`, "&#39;", "'").Replace(m[1])
}

// brandOnDisk is a file of .yars/brands, "" when it is not there.
func (e *env) brandOnDisk(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(export.BrandsDir(e.dir), name))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// Export › Brands lists the brands with their colours and how many
// engagements print with each (those that name none print with "default").
// Edit fills the form beside them; a file that does not read is a line above.
func TestBrandsPage(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	b := brandsPage(t, e, "")
	if n := checkEmptyRows(t, brandsPath, b); n != 1 {
		t.Errorf("%d empty tables", n)
	}
	const newLink = `<a class="btn primary w160" href="` + brandsPath + `" aria-keyshortcuts="N">New brand</a>`
	wantAll(t, "the page without a brand", b, newLink, "<h1>Brands</h1>", "<h2>New brand</h2>", `<input type="hidden" name="new" value="1">`,
		`name="id" value="default" required>`, `name="cover" value="#13233F" required>`, `name="accent" value="#F26B1D" required>`, `name="classification" value="CONFIDENTIAL">`,
		`<input type="file" name="logo" accept="image/png" aria-label="Logo">`, `<div class="errslot"></div>`, `<span class="slot w112"></span>`)
	if strings.Contains(b, "nologo") || strings.Contains(b, "brand-delete") {
		t.Error("a new brand has a logo to remove or can be deleted")
	}

	a := gitrepo.Author{Name: "dora", Email: "dora@yars.local"}
	for _, id := range []string{"beta", "gamma", "delta"} {
		if err := e.srv.Store.CreateEngagement(store.Engagement{ID: id, Name: id}, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.srv.Store.Archive("gamma", wDora); err != nil {
		t.Fatal(err)
	}
	delta, err := e.srv.Store.Engagement("delta")
	if err != nil {
		t.Fatal(err)
	}
	delta.Brand = "default"
	if err := e.srv.Store.UpdateEngagement(delta, wDora); err != nil {
		t.Fatal(err)
	}
	logo := string(logoPNG(t, 30, 8))
	e.brands(t, map[string]string{"acme.yaml": acmeBrand, "acme.png": logo, "broken.yaml": "name: X\ncover: red\n",
		"default.yaml": "name: The firm\ncover: \"#FFFFFF\"\naccent: \"0a0b0c\"\n"})
	e.useBrand(t, "acme")

	b = brandsPage(t, e, "?edit=acme")
	var rows []string
	for _, m := range regexp.MustCompile(`(?s)<tr[ >].*?</tr>`).FindAllString(between(b, "<tbody>", "</tbody>"), -1) {
		rows = append(rows, regexp.MustCompile(`\s*\n\s*`).ReplaceAllString(m, ""))
	}
	colour := func(name, hex string) string {
		return `<span class="mono" title="` + name + ` ` + hex + `"><svg class="swatch" viewBox="0 0 20 20" aria-hidden="true"><rect width="20" height="20" fill="` + hex + `"></rect></svg>` + hex + `</span>`
	}
	colours := func(cover, accent string) string {
		return `<td class="stack">` + colour("Cover", cover) + colour("Accent", accent) + `</td>`
	}
	const english = `<td class="stack"><span class="mono">en</span><span class="muted">&nbsp;</span></td>`
	want := []string{
		`<tr class="editing" data-rowkeys><td class="stack"><span class="strong" title="ACME Security">ACME Security</span><span class="mono" title="acme.yaml">acme.yaml</span></td>` +
			colours("#102A43", "#F2C230") + `<td title="ACME RESTRICTED">ACME RESTRICTED</td>` + english + `<td class="num">1</td>` +
			`<td><span class="btn save sm w96" aria-current="true" tabindex="0" data-nav id="row-brand-acme">Editing</span></td></tr>`,
		`<tr data-rowkeys><td class="stack"><span class="strong" title="The firm">The firm</span><span class="mono" title="default.yaml">default.yaml</span></td>` +
			colours("#FFFFFF", "#0A0B0C") + `<td title="">—</td>` + english + `<td class="num">3</td>` +
			`<td><a class="btn ghost sm w96" href="` + brandsPath + `?edit=default" data-nav id="row-brand-default" aria-keyshortcuts="E">Edit</a></td></tr>`,
	}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("the rows:\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	const broken = `broken.yaml: cover: six hex digits, like &#34;#102A43&#34;`
	wantAll(t, "the page", b, newLink, `<p class="checkerr" title="`+broken+`">`+broken+`</p>`,
		`<th>Brand</th><th class="c-colour">Colours</th><th>Classification</th><th class="c-lang">Language</th><th class="c-num">Engagements</th><th class="c-act">Action</th>`,
		"<h2>Edit brand</h2>", `name="id" value="acme" required readonly>`, `name="name" value="ACME Security" required autofocus>`, `name="cover" value="#102A43" required>`,
		`name="accent" value="#F2C230" required>`, `name="classification" value="ACME RESTRICTED">`, `name="base" value="`+store.BodyHash(acmeBrand+logo)+`">`,
		`<span class="mono scriptname" title="acme.png">acme.png</span>`, `<input type="checkbox" name="nologo" value="1">Remove logo`,
		`<button class="btn danger sm w112" form="brand-delete" data-confirm="Delete the brand acme?">Delete</button>`)
	wantAll(t, "the brand default", brandsPage(t, e, "?edit=default"), `data-confirm="Delete the brand default? 3 engagements print it">Delete</button>`, `<span class="mono scriptname" title=""></span>`)
	// what is no brand of the list is not opened; the ID of a new one is free
	for _, q := range []string{"", "?edit=broken", "?edit=nope", "?edit=..%2Fx"} {
		if b := brandsPage(t, e, q); !strings.Contains(b, "<h2>New brand</h2>") || valueOf(b, "id") != "" || strings.Contains(b, `class="editing"`) {
			t.Errorf("%q does not open a new brand", q)
		}
	}

	// the engagement is archived, the brands are not its own
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	brandsPage(t, e, "?edit=acme")
	if rec := sendBrand(t, e, "dora", brandFields("base", store.BodyHash(acmeBrand+logo), "name", "ACME"), nil); rec.Code != http.StatusSeeOther {
		t.Errorf("a save from an archived engagement: %d %s", rec.Code, brandError(rec.Body.String()))
	}
}

// A save is one commit by who saved it and one row in Activity: the brand's
// file, and its logo when one is sent, kept or removed. A refused save keeps
// what was typed and leaves no file and no commit.
func TestBrandSave(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	const saved = "name: ACME Security\ncover: '#102A43'\naccent: '#F2C230'\nclassification: ACME RESTRICTED\n"
	head := func() string {
		t.Helper()
		h, err := gitrepo.ReadHead(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	last := head()
	lastAudit := func() int64 {
		t.Helper()
		l, err := e.srv.Store.DB().AuditLog(1)
		if err != nil || len(l) == 0 {
			t.Fatal(l, err)
		}
		return l[0].ID
	}
	seen := lastAudit()
	save := func(what string, fields map[string]string, logo []byte) {
		t.Helper()
		fields["base"] = valueOf(brandsPage(t, e, "?edit=acme"), "base")
		rec := sendBrand(t, e, "dora", fields, logo)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != brandsPath+"?edit=acme" {
			t.Fatalf("%s: %d %s", what, rec.Code, brandError(rec.Body.String()))
		}
		if cs, err := e.srv.Store.Repo().Commits(last, head()); err != nil || len(cs) != 1 || e.mainCommit(t) != "dora|brands: save acme" {
			t.Errorf("%s: %d commits, the last %q (%v)", what, len(cs), e.mainCommit(t), err)
		}
		last = head()
		l, _ := e.srv.Store.DB().AuditLog(1)
		if len(l) != 1 || l[0].ID != seen+1 || l[0].Actor != "dora" || l[0].Action != "settings" || l[0].Detail != "brands: save acme" {
			t.Errorf("%s: in Activity: %+v", what, l)
		}
		seen = lastAudit()
	}
	one, two := logoPNG(t, 30, 8), logoPNG(t, 8, 30)

	save("a new brand", brandFields("new", "1", "cover", " 102a43 "), one)
	if got := e.brandOnDisk(t, "acme.yaml"); got != saved || e.brandOnDisk(t, "acme.png") != string(one) {
		t.Errorf("the file of a new brand:\n%s\nwant\n%s", got, saved)
	}
	save("another name", brandFields("name", "ACME"), nil)
	if b, err := export.OpenBrand(export.BrandsDir(e.dir), "acme"); err != nil || b.Name != "ACME" || !bytes.Equal(b.Logo, one) {
		t.Errorf("a save without a logo: %q, its logo kept: %v (%v)", b.Name, bytes.Equal(b.Logo, one), err)
	}
	save("another logo", brandFields("name", "ACME"), two)
	if e.brandOnDisk(t, "acme.png") != string(two) {
		t.Error("the new logo is not there")
	}
	save("Remove logo", brandFields("name", "ACME", "nologo", "1"), nil)
	if e.brandOnDisk(t, "acme.png") != "" {
		t.Error("the removed logo is there")
	}
	save("no classification", brandFields("name", "ACME", "classification", ""), nil)
	if b, err := export.OpenBrand(export.BrandsDir(e.dir), "acme"); err != nil || b.Classification != "" {
		t.Errorf("an empty classification: %q (%v)", b.Classification, err)
	}

	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, image.NewGray(image.Rect(0, 0, 8, 8)), nil); err != nil {
		t.Fatal(err)
	}
	before := e.brandOnDisk(t, "acme.yaml")
	for _, c := range []struct {
		what   string
		fields map[string]string
		logo   []byte
		want   string
	}{
		{"a JPEG", brandFields("new", "1", "id", "other", "name", "Typed"), jpg.Bytes(), "logo: cannot be read as a PNG"},
		{"an empty file", brandFields("new", "1", "id", "other", "name", "Typed"), []byte{}, "logo: cannot be read as a PNG"},
		{"a logo over 1 MB", brandFields("new", "1", "id", "other", "name", "Typed"), make([]byte, export.MaxLogo+1), "logo: at most 1 MB"},
		{"a bad colour", brandFields("new", "1", "id", "other", "name", "Typed", "cover", "navy"), one, `cover: six hex digits, like "#102A43"`},
		{"no name", brandFields("new", "1", "id", "other", "name", " "), nil, "name: one line of 1 to 60 characters"},
		{"a used ID", brandFields("new", "1", "name", "Typed"), nil, "id already used"},
		{"a path as ID", brandFields("new", "1", "id", "../x", "name", "Typed"), nil, "id: lowercase letters, digits, - and _"},
		{"no ID", brandFields("new", "1", "id", "", "name", "Typed"), nil, "id: lowercase letters, digits, - and _"},
	} {
		rec := sendBrand(t, e, "dora", c.fields, c.logo)
		b := rec.Body.String()
		if rec.Code != http.StatusBadRequest || brandError(b) != c.want {
			t.Errorf("%s: %d %q, want %q", c.what, rec.Code, brandError(b), c.want)
		}
		for _, k := range []string{"id", "name", "cover", "accent", "classification"} {
			if got := valueOf(b, k); got != strings.TrimSpace(c.fields[k]) {
				t.Errorf("%s: %s is %q, typed %q", c.what, k, got, c.fields[k])
			}
		}
		if e.brandOnDisk(t, "other.yaml") != "" || e.brandOnDisk(t, "other.png") != "" || e.brandOnDisk(t, "../x.yaml") != "" || e.brandOnDisk(t, "acme.yaml") != before {
			t.Errorf("%s: a file is written", c.what)
		}
	}
	if head() != last || lastAudit() != seen {
		t.Errorf("a refused save is a commit (%s) or a row in Activity", e.mainCommit(t))
	}
	if strings.Contains(e.log.Text(), "ACME") || strings.Contains(e.log.Text(), "Typed") {
		t.Errorf("a brand's name is in the log:\n%s", e.log.Text())
	}
}

// Without a logo to remove, Remove logo and Delete are saves like any other:
// git is not told of a file it never had.
func TestBrandWithoutLogo(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	e.brands(t, map[string]string{"acme.yaml": acmeBrand})
	if rec := sendBrand(t, e, "dora", brandFields("base", store.BodyHash(acmeBrand), "name", "ACME", "nologo", "1"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("a save with Remove logo: %d %s", rec.Code, brandError(rec.Body.String()))
	}
	if rec := e.do(t, "dora", "POST", brandsPath+"/delete", url.Values{"id": {"acme"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d %s", rec.Code, brandError(rec.Body.String()))
	}
	if e.brandOnDisk(t, "acme.yaml") != "" || e.mainCommit(t) != "dora|brands: delete acme" {
		t.Errorf("the brand is there, or the last commit is %q", e.mainCommit(t))
	}
}

// Somebody else saved, or deleted, the brand while it was edited: nothing is
// written over it. What was typed stays, and a second Save goes through.
func TestBrandSaveStale(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	e.brands(t, map[string]string{"acme.yaml": acmeBrand})
	const stale = "The brand changed since you read it"
	base := valueOf(brandsPage(t, e, "?edit=acme"), "base")
	theirs := strings.Replace(acmeBrand, "ACME Security", "Theirs", 1)
	e.brands(t, map[string]string{"acme.yaml": theirs})
	mine := brandFields("base", base, "name", "Mine")
	rec := sendBrand(t, e, "dora", mine, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusConflict || brandError(b) != stale || e.brandOnDisk(t, "acme.yaml") != theirs {
		t.Fatalf("a stale save: %d %q, the file:\n%s", rec.Code, brandError(b), e.brandOnDisk(t, "acme.yaml"))
	}
	if valueOf(b, "name") != "Mine" || valueOf(b, "base") != store.BodyHash(theirs) || !strings.Contains(b, `<span class="strong" title="Theirs">Theirs</span>`) {
		t.Errorf("the form holds %q on %q, the table shows theirs: %v", valueOf(b, "name"), valueOf(b, "base"), strings.Contains(b, ">Theirs<"))
	}
	mine["base"] = valueOf(b, "base")
	if rec := sendBrand(t, e, "dora", mine, nil); rec.Code != http.StatusSeeOther || !strings.Contains(e.brandOnDisk(t, "acme.yaml"), "name: Mine\n") {
		t.Fatalf("the second save: %d %q", rec.Code, brandError(rec.Body.String()))
	}

	mine["base"] = valueOf(brandsPage(t, e, "?edit=acme"), "base")
	if rec := e.do(t, "dora", "POST", brandsPath+"/delete", url.Values{"id": {"acme"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatal("delete:", rec.Code)
	}
	rec = sendBrand(t, e, "dora", mine, nil)
	b = rec.Body.String()
	if rec.Code != http.StatusConflict || brandError(b) != stale || valueOf(b, "name") != "Mine" || e.brandOnDisk(t, "acme.yaml") != "" {
		t.Fatalf("a save of a deleted brand: %d %q", rec.Code, brandError(b))
	}
	mine["base"], mine["new"] = valueOf(b, "base"), valueOf(b, "new")
	if rec := sendBrand(t, e, "dora", mine, nil); rec.Code != http.StatusSeeOther || !strings.Contains(e.brandOnDisk(t, "acme.yaml"), "name: Mine\n") {
		t.Fatalf("the second save of a deleted brand: %d %q", rec.Code, brandError(rec.Body.String()))
	}
}

// A logo is part of the brand that was read: somebody else's new one is not
// written over, nor removed, without a word.
func TestBrandLogoStale(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	// made here: a save of a pushed brand writes its file in other quotes
	if rec := sendBrand(t, e, "dora", brandFields("new", "1"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("a new brand: %d %q", rec.Code, brandError(rec.Body.String()))
	}
	base := valueOf(brandsPage(t, e, "?edit=acme"), "base")
	theirs, mine := logoPNG(t, 30, 8), logoPNG(t, 8, 30)
	if rec := sendBrand(t, e, "dora", brandFields("base", base), theirs); rec.Code != http.StatusSeeOther {
		t.Fatalf("the first logo: %d %q", rec.Code, brandError(rec.Body.String()))
	}
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"another logo": sendBrand(t, e, "dora", brandFields("base", base), mine),
		"Remove logo":  sendBrand(t, e, "dora", brandFields("base", base, "nologo", "1"), nil),
	} {
		if rec.Code != http.StatusConflict || brandError(rec.Body.String()) != "The brand changed since you read it" {
			t.Errorf("%s: %d %q", what, rec.Code, brandError(rec.Body.String()))
		}
	}
	if e.brandOnDisk(t, "acme.png") != string(theirs) {
		t.Error("the first logo is gone")
	}
	base = valueOf(brandsPage(t, e, "?edit=acme"), "base")
	if rec := sendBrand(t, e, "dora", brandFields("base", base), mine); rec.Code != http.StatusSeeOther || e.brandOnDisk(t, "acme.png") != string(mine) {
		t.Errorf("a logo on top of the first: %d %q", rec.Code, brandError(rec.Body.String()))
	}
}

// A logo that lies there without its brand is not the new brand's, and a save
// that would keep a broken one is refused: the brand would not open.
func TestBrandStrayLogo(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	e.brands(t, map[string]string{"acme.png": string(logoPNG(t, 30, 8))})
	if rec := sendBrand(t, e, "dora", brandFields("new", "1"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("a new brand: %d %q", rec.Code, brandError(rec.Body.String()))
	}
	if e.brandOnDisk(t, "acme.png") != "" {
		t.Error("the new brand has the logo somebody left there")
	}

	e.brands(t, map[string]string{"acme.png": "no picture"})
	before := e.brandOnDisk(t, "acme.yaml")
	rec := sendBrand(t, e, "dora", brandFields("base", store.BodyHash(before+"no picture"), "name", "ACME"), nil)
	if rec.Code != http.StatusBadRequest || brandError(rec.Body.String()) != "brand acme: acme.png: logo: cannot be read as a PNG" || e.brandOnDisk(t, "acme.yaml") != before {
		t.Errorf("a save that keeps a broken logo: %d %q", rec.Code, brandError(rec.Body.String()))
	}
}

// A brand goes with its logo in one commit, unless an engagement names it, or
// one cannot be read, which might. The brand "default" goes while engagements
// that name none print it.
func TestBrandDelete(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	e.brands(t, map[string]string{"acme.yaml": acmeBrand, "acme.png": string(logoPNG(t, 30, 8)), "default.yaml": acmeBrand, "spare.yaml": acmeBrand})
	e.useBrand(t, "acme")
	del := func(id string) (int, string) {
		t.Helper()
		rec := e.do(t, "dora", "POST", brandsPath+"/delete", url.Values{"id": {id}}, nil)
		return rec.Code, rec.Body.String()
	}
	if code, b := del("acme"); code != http.StatusBadRequest || brandError(b) != "still used by: acme" || valueOf(b, "id") != "acme" || e.brandOnDisk(t, "acme.yaml") == "" || e.brandOnDisk(t, "acme.png") == "" {
		t.Errorf("a brand in use: %d %q", code, brandError(b))
	}
	e.useBrand(t, "")
	if code, b := del("acme"); code != http.StatusSeeOther || e.brandOnDisk(t, "acme.yaml") != "" || e.brandOnDisk(t, "acme.png") != "" || e.mainCommit(t) != "dora|brands: delete acme" {
		t.Errorf("a brand no engagement names: %d %q, the last commit %q", code, brandError(b), e.mainCommit(t))
	}
	if code, b := del("default"); code != http.StatusSeeOther || e.brandOnDisk(t, "default.yaml") != "" {
		t.Errorf("the brand default: %d %q", code, brandError(b))
	}
	if l, _ := e.srv.Store.DB().AuditLog(1); len(l) != 1 || l[0].Action != "settings" || l[0].Detail != "brands: delete default" {
		t.Errorf("in Activity: %+v", l)
	}
	for _, id := range []string{"acme", "../spare", ""} {
		if code, _ := del(id); code != http.StatusNotFound {
			t.Errorf("%q, which is not there: %d", id, code)
		}
	}

	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, gitrepo.Author{Name: "dora", Email: "dora@yars.local"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "engagements", "beta", "engagement.yaml"), []byte("name: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, b := del("spare"); code != http.StatusBadRequest || !strings.Contains(brandError(b), "engagement beta: ") || e.brandOnDisk(t, "spare.yaml") == "" {
		t.Errorf("with an engagement that does not read: %d %q", code, brandError(b))
	}
}

// An engagement's General panel has the brand its reports print: a director
// picks one, the others read its name. The form sends the brand it showed
// beside the one picked, so a page opened before somebody changed the brand
// does not put the older one back.
func TestEngagementBrandSelect(t *testing.T) {
	e := setup(t)
	e.brands(t, map[string]string{"acme.yaml": acmeBrand, "other.yaml": strings.Replace(acmeBrand, "ACME Security", "The other firm", 1)})
	const path = "/e/acme/settings"
	field := func(user string) string { // the cells of the panel after AI, the first of them its own
		t.Helper()
		rec := e.do(t, user, "GET", path, nil, nil)
		if rec.Code != 200 {
			t.Fatal(path, user, rec.Code)
		}
		b := between(rec.Body.String(), `<div class="fgrid two">`, "</div>\n  </")
		b, _, _ = strings.Cut(b, `<div class="pfoot`)
		_, b, ok := strings.Cut(b, ">AI</span>")
		if !ok {
			t.Fatalf("%s: no field after AI", user)
		}
		return b
	}
	slct := func(was, gone, selected string) string {
		s := `<label class="field">Brand<input type="hidden" name="brand_was" value="` + was + `"><select name="brand" data-draft>`
		for _, o := range [][2]string{{"", "Default"}, {gone, gone}, {"acme", "ACME Security · acme"}, {"other", "The other firm · other"}} {
			if o[0] == "" && o[1] == "" { // nothing is gone
				continue
			}
			s += `<option value="` + o[0] + `"`
			if o[0] == selected {
				s += " selected"
			}
			s += ">" + o[1] + "</option>"
		}
		return s + "</select></label>"
	}
	read := func(name string) string {
		return `<div class="field"><span class="flabel">Brand</span><span class="fvalue" title="` + name + `">` + name + `</span></div>`
	}
	shows := func(what, user, want string) {
		t.Helper()
		if got := field(user); !strings.Contains(got, want) {
			t.Errorf("%s, %s:\n%s\nwant\n%s", what, user, got, want)
		}
	}
	file := func() string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(e.dir, "engagements", "acme", "engagement.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	save := func(code int, more ...string) string {
		t.Helper()
		f := url.Values{"name": {"ACME Web"}, "client": {""}, "start": {""}, "end": {""}}
		for i := 0; i+1 < len(more); i += 2 {
			f.Set(more[i], more[i+1])
		}
		rec := e.do(t, "dora", "POST", path, f, nil)
		if rec.Code != code {
			t.Fatalf("a save with %q: %d, want %d", more, rec.Code, code)
		}
		return rec.Body.String()
	}

	none := file()
	shows("no brand", "dora", slct("", "", ""))
	shows("no brand", "alice", read("Default"))
	save(http.StatusSeeOther, "brand", "acme", "brand_was", "")
	if got := file(); got != none+"brand: acme\n" {
		t.Errorf("a brand picked:\n%s", got)
	}
	shows("a brand", "dora", slct("acme", "", "acme"))
	shows("a brand", "alice", read("ACME Security"))
	save(http.StatusSeeOther, "brand", "other", "brand_was", "acme")
	if got := file(); got != none+"brand: other\n" {
		t.Errorf("another brand:\n%s", got)
	}
	save(http.StatusSeeOther, "name", "One") // a form without the field
	if got := file(); !strings.Contains(got, "name: One\n") || !strings.Contains(got, "brand: other\n") {
		t.Errorf("a form without the field:\n%s", got)
	}
	save(http.StatusSeeOther, "name", "Two", "brand", "acme", "brand_was", "acme") // it was open since before
	if got := file(); !strings.Contains(got, "name: Two\n") || !strings.Contains(got, "brand: other\n") {
		t.Errorf("a form older than the brand:\n%s", got)
	}

	// an unknown brand, and whatever else does not open, is refused; the form
	// keeps what was picked and the next save still changes it
	const why = "brand nope: .yars/brands/nope.yaml not found"
	before := file()
	b := save(http.StatusBadRequest, "name", "Three", "brand", "nope", "brand_was", "other")
	if !strings.Contains(b, `<span class="pstate error" title="`+why+`">`+why+`</span>`) || !strings.Contains(b, slct("other", "nope", "nope")) || valueOf(b, "name") != "Three" {
		t.Errorf("an unknown brand:\n%s", between(b, "<h2>General</h2>", `<div class="pfoot`))
	}
	save(http.StatusBadRequest, "brand", "../acme", "brand_was", "other")
	if b := save(http.StatusBadRequest, "name", "", "brand", "acme", "brand_was", "other"); !strings.Contains(b, slct("other", "", "acme")) {
		t.Errorf("another field is refused:\n%s", between(b, "<h2>General</h2>", `<div class="pfoot`))
	}
	if b := save(http.StatusBadRequest, "name", "", "brand", "acme", "brand_was", "acme"); !strings.Contains(b, slct("other", "", "other")) {
		t.Errorf("another field of an older form is refused:\n%s", between(b, "<h2>General</h2>", `<div class="pfoot`))
	}
	if got := file(); got != before {
		t.Errorf("a refused save wrote:\n%s", got)
	}
	if rec := e.do(t, "alice", "POST", path, url.Values{"name": {"X"}, "brand": {"nope"}, "brand_was": {"other"}}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("a pentester's save: %d", rec.Code)
	}

	// a brand that is gone stays as its ID, and a save that leaves it there
	// goes through
	if err := os.Remove(filepath.Join(export.BrandsDir(e.dir), "other.yaml")); err != nil {
		t.Fatal(err)
	}
	gone := strings.Replace(slct("other", "other", "other"), `<option value="other" selected>The other firm · other</option>`, "", 1)
	shows("a brand that is gone", "dora", gone)
	shows("a brand that is gone", "alice", read("other"))
	save(http.StatusSeeOther, "name", "Four", "brand", "other", "brand_was", "other")

	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	shows("archived", "dora", read("other"))
	if err := e.srv.Store.Unarchive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	save(http.StatusSeeOther, "name", "ACME Web", "brand", "", "brand_was", "other")
	if got := file(); got != none {
		t.Errorf("the brand cleared:\n%s\nwant\n%s", got, none)
	}
}

// languages writes files into .yars/languages and commits them, as a push does.
func (e *env) languages(t *testing.T, files map[string]string) {
	t.Helper()
	dir := export.LanguagesDir(e.dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, ".yars/languages/"+name)
	}
	if err := e.srv.Store.Repo().Commit(paths, "pushed", gitrepo.Author{Name: "dora", Email: "dora@yars.local"}); err != nil {
		t.Fatal(err)
	}
}

// selectOf are the options of the select name on a page, the chosen one with a *.
func selectOf(b, name string) string {
	var out []string
	for _, m := range regexp.MustCompile(`<option value="([^"]*)"( selected)?>([^<]*)</option>`).FindAllStringSubmatch(between(b, `<select name="`+name+`">`, "</select>"), -1) {
		o := m[1] + "=" + m[3]
		if m[2] != "" {
			o = "*" + o
		}
		out = append(out, o)
	}
	return strings.Join(out, " ")
}

const dateOptions = "YYYY-MM-DD=YYYY-MM-DD DD.MM.YYYY=DD.MM.YYYY DD/MM/YYYY=DD/MM/YYYY MM/DD/YYYY=MM/DD/YYYY"

// The brand editor has the languages of the server and the formats of a date. A
// save keeps both, and writes neither key for what a report has without it.
func TestBrandLanguageForm(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	e.languages(t, map[string]string{"de.yaml": "chapter.scope: Umfang\n", "pt-br.yaml": "", "fr.yaml": "chapter.scop: x\n"})
	b := brandsPage(t, e, "")
	if got := selectOf(b, "language"); got != "=en de=de pt-br=pt-br" {
		t.Errorf("the languages of a new brand: %q", got)
	}
	if got := selectOf(b, "date_format"); got != dateOptions {
		t.Errorf("its formats of a date: %q", got)
	}
	save := func(fields map[string]string) string {
		t.Helper()
		if fields["new"] == "" {
			fields["base"] = valueOf(brandsPage(t, e, "?edit=acme"), "base")
		}
		if rec := sendBrand(t, e, "dora", fields, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("a save: %d %q", rec.Code, brandError(rec.Body.String()))
		}
		_, more, _ := strings.Cut(e.brandOnDisk(t, "acme.yaml"), "classification: ACME RESTRICTED\n")
		return more
	}
	if got := save(brandFields("new", "1", "language", "de", "date_format", "DD.MM.YYYY")); got != "language: de\ndate_format: DD.MM.YYYY\n" {
		t.Errorf("a brand in German: %q", got)
	}
	b = brandsPage(t, e, "?edit=acme")
	if got := selectOf(b, "language"); got != "=en *de=de pt-br=pt-br" {
		t.Errorf("the brand's language: %q", got)
	}
	if got := selectOf(b, "date_format"); got != strings.Replace(dateOptions, "DD.MM", "*DD.MM", 1) {
		t.Errorf("the brand's format: %q", got)
	}
	// what the page shows, sent as it is with another name
	if got := save(brandFields("name", "ACME", "language", "de", "date_format", "DD.MM.YYYY")); got != "language: de\ndate_format: DD.MM.YYYY\n" {
		t.Errorf("another value changed: %q", got)
	}
	// English and YYYY-MM-DD are what a report has without the keys
	if got := save(brandFields("language", "", "date_format", "YYYY-MM-DD")); got != "" {
		t.Errorf("back in English: %q", got)
	}
	if got := save(brandFields("language", "en")); got != "" {
		t.Errorf("English by its code: %q", got)
	}

	before := e.brandOnDisk(t, "acme.yaml")
	base := valueOf(brandsPage(t, e, "?edit=acme"), "base")
	for _, c := range []struct{ field, value, want string }{
		{"language", "../de", "language: a code like de or pt-br"},
		{"language", "nl", "brand acme: language nl: .yars/languages/nl.yaml not found"},
		{"language", "fr", "brand acme: language fr: fr.yaml: chapter.scop: there is no such word"},
		{"date_format", "D.M.YY", "date_format: one of YYYY-MM-DD, DD.MM.YYYY, DD/MM/YYYY, MM/DD/YYYY"},
	} {
		rec := sendBrand(t, e, "dora", brandFields("base", base, c.field, c.value, "name", "Typed"), nil)
		b := rec.Body.String()
		if rec.Code != http.StatusBadRequest || brandError(b) != c.want || valueOf(b, "name") != "Typed" || e.brandOnDisk(t, "acme.yaml") != before {
			t.Errorf("%s %s: %d %q, want %q", c.field, c.value, rec.Code, brandError(b), c.want)
		}
		if c.field == "language" && !strings.Contains(selectOf(b, "language"), "*"+c.value+"="+c.value) {
			t.Errorf("what was picked is not kept: %q", selectOf(b, "language"))
		}
	}

	// in the simple workflow too
	e = setupSimple(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	e.languages(t, map[string]string{"de.yaml": ""})
	if rec := sendBrand(t, e, "ben", brandFields("new", "1", "language", "de"), nil); rec.Code != http.StatusSeeOther || !strings.HasSuffix(e.brandOnDisk(t, "acme.yaml"), "language: de\n") {
		t.Errorf("the simple workflow: %d", rec.Code)
	}
}

// The brand editor's Page per finding is ticked for a new brand. A save without
// the tick writes the key, one with it writes none, and a refused save keeps
// what was picked.
func TestBrandPagePerFinding(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	const on, off = `<label class="chk"><input type="checkbox" name="page_per_finding" value="1" checked>Page per finding</label>`,
		`<label class="chk"><input type="checkbox" name="page_per_finding" value="1">Page per finding</label>`
	wantAll(t, "a new brand", brandsPage(t, e, ""), on)
	const key = "page_per_finding: false\n"
	save := func(what, tick, box string, keyed bool, more ...string) {
		t.Helper()
		if rec := sendBrand(t, e, "dora", brandFields(append(more, "page_per_finding", tick)...), nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d %q", what, rec.Code, brandError(rec.Body.String()))
		}
		if got := e.brandOnDisk(t, "acme.yaml"); strings.Contains(got, key) != keyed || strings.Contains(got, "page_per_finding") != keyed {
			t.Errorf("%s: the file\n%s", what, got)
		}
		wantAll(t, what, brandsPage(t, e, "?edit=acme"), box)
	}
	save("without the tick", "", off, true, "new", "1")
	base := func() string { return valueOf(brandsPage(t, e, "?edit=acme"), "base") }
	rec := sendBrand(t, e, "dora", brandFields("base", base(), "page_per_finding", "", "cover", "navy"), nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("a wrong colour: %d", rec.Code)
	}
	wantAll(t, "a refused save", rec.Body.String(), off)
	save("with the tick", "1", on, false, "base", base())
}

// A brand whose language is gone can still be edited and deleted: that is how it
// is put right. Its reports are refused meanwhile.
func TestBrandLanguageGone(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	german := acmeBrand + "language: de\n"
	e.brands(t, map[string]string{"acme.yaml": german})
	b := brandsPage(t, e, "?edit=acme")
	if got := selectOf(b, "language"); got != "=en *de=de" {
		t.Errorf("the languages: %q", got)
	}
	const why = "acme.yaml: language: there is no .yars/languages/de.yaml"
	wantAll(t, "the page", b, "<h2>Edit brand</h2>", `<p class="checkerr" title="`+why+`">`+why+`</p>`)
	base := valueOf(b, "base")
	const refused = "brand acme: language de: .yars/languages/de.yaml not found"
	if rec := sendBrand(t, e, "dora", brandFields("base", base, "language", "de"), nil); rec.Code != http.StatusBadRequest || brandError(rec.Body.String()) != refused || e.brandOnDisk(t, "acme.yaml") != german {
		t.Errorf("a save that keeps it: %d %q", rec.Code, brandError(rec.Body.String()))
	}

	// an engagement does not get it; one that has it shows the brand's name
	if rec := e.do(t, "dora", "POST", "/e/acme/settings", url.Values{"name": {"ACME"}, "brand": {"acme"}, "brand_was": {""}}, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), refused) {
		t.Errorf("picked for an engagement: %d", rec.Code)
	}
	e.useBrand(t, "acme")
	if b := e.do(t, "alice", "GET", "/e/acme/settings", nil, nil).Body.String(); !strings.Contains(b, `<span class="fvalue" title="ACME Security">ACME Security</span>`) {
		t.Error("the engagement's brand has no name")
	}
	if rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), refused) {
		t.Errorf("the preview: %d", rec.Code)
	}
	e.useBrand(t, "")

	if rec := sendBrand(t, e, "dora", brandFields("base", base), nil); rec.Code != http.StatusSeeOther || strings.Contains(e.brandOnDisk(t, "acme.yaml"), "language") {
		t.Errorf("a save in English: %d %q", rec.Code, brandError(rec.Body.String()))
	}
	e.brands(t, map[string]string{"acme.yaml": german})
	if rec := e.do(t, "dora", "POST", brandsPath+"/delete", url.Values{"id": {"acme"}}, nil); rec.Code != http.StatusSeeOther || e.brandOnDisk(t, "acme.yaml") != "" {
		t.Errorf("its deletion: %d", rec.Code)
	}
}

// The table has each brand's language and how many of its words are missing. A
// language file that does not read is a line above, as a brand's is.
func TestBrandsLanguageColumn(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	var all, but4 strings.Builder
	for i, k := range export.Keys() {
		line := string(k.Key) + ": x\n"
		all.WriteString(line)
		if i >= 4 {
			but4.WriteString(line)
		}
	}
	e.languages(t, map[string]string{"de.yaml": but4.String(), "nl.yaml": all.String(), "fr.yaml": "chapter.scop: x\n"})
	brand := func(name, code string) string {
		return strings.Replace(acmeBrand, "ACME Security", name, 1) + "language: " + code + "\n"
	}
	e.brands(t, map[string]string{"a.yaml": brand("A", "de"), "b.yaml": brand("B", "nl"), "c.yaml": brand("C", "en")})
	b := brandsPage(t, e, "")
	cells := regexp.MustCompile(`<td class="stack"><span class="mono">([^<]*)</span><span class="muted">([^<]*)</span></td>`).FindAllStringSubmatch(b, -1)
	var got []string
	for _, c := range cells {
		got = append(got, c[1]+"|"+c[2])
	}
	if strings.Join(got, " ") != "de|4 missing nl|&nbsp; en|&nbsp;" {
		t.Errorf("the languages: %q", got)
	}
	wantAll(t, "the page", b, `<p class="checkerr" title="languages/fr.yaml: chapter.scop: there is no such word">languages/fr.yaml: chapter.scop: there is no such word</p>`)
}

// langRows are the rows of the panel Languages, "code|missing|brands" with a
// "-" when Delete is off.
func langRows(b string) string {
	p := between(b, `<section class="panel sys" id="languages">`, "</section>")
	var out []string
	for _, m := range regexp.MustCompile(`(?s)<tr data-rowkeys><td class="mono">([^<]*)</td><td class="num">([^<]*)</td><td class="num">([^<]*)</td>(.*?)</tr>`).FindAllStringSubmatch(p, -1) {
		row := m[1] + "|" + m[2] + "|" + m[3]
		if strings.Contains(m[4], " disabled>Delete</button>") {
			row += "-"
		}
		out = append(out, row)
	}
	return strings.Join(out, " ")
}

// A language is a file on the Brands page: a director downloads the English
// words, uploads them in their own language, and deletes what no brand is in.
func TestLanguageFiles(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	all := len(export.Keys())
	const files = brandsPath + "/languages"
	if got := langRows(brandsPage(t, e, "")); got != "en|0|0-" {
		t.Errorf("without a language: %q", got)
	}
	rec := e.do(t, "dora", "GET", files+"/en.yaml", nil, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Disposition") != `attachment; filename="en.yaml"` || rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(rec.Body.String(), "\nchapter.scope: Scope and overview\n") {
		t.Fatalf("the English words: %d %v\n%s", rec.Code, rec.Header(), rec.Body.String())
	}
	german := strings.Replace(rec.Body.String(), "Scope and overview", "Umfang", 1)
	if rec := e.uploadFile(t, "dora", files, "file", "de.yaml", []byte(german)); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != brandsPath+"#languages" {
		t.Fatalf("an upload: %d %s", rec.Code, rec.Body.String())
	}
	if got := e.mainCommit(t); got != "dora|languages: save de" {
		t.Errorf("commit %q", got)
	}
	e.uploadFile(t, "dora", files, "file", "nl.yaml", []byte("chapter.scope: Omvang\n"))
	e.brands(t, map[string]string{"acme.yaml": acmeBrand + "language: de\n", "plain.yaml": acmeBrand})
	b := brandsPage(t, e, "")
	if got := langRows(b); got != "en|0|1- de|0|1- nl|"+strconv.Itoa(all-1)+"|0" {
		t.Errorf("the rows: %q", got)
	}
	wantAll(t, "the panel", b, `<form class="actions" method="post" action="`+files+`" enctype="multipart/form-data">`,
		`<a class="btn ghost sm w96" href="`+files+`/de.yaml" download data-nav id="row-lang-de">Download</a>`)
	if got := e.do(t, "dora", "GET", files+"/de.yaml", nil, nil).Body.String(); got != german {
		t.Errorf("its download:\n%s", got)
	}

	refused := func(what string, rec *httptest.ResponseRecorder, says string) {
		t.Helper()
		b := rec.Body.String()
		wantAll(t, what, between(b, `id="languages"`, "</form>"), `<span class="pstate error" title="`+says+`">`+says+`</span>`, ` required aria-label="Language file" autofocus>`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(b, "<h2>New brand</h2>") {
			t.Errorf("%s: %d", what, rec.Code)
		}
	}
	at := e.mainHead(t)
	refused("a word that is none", e.uploadFile(t, "dora", files, "file", "fr.yaml", []byte("chapter.scop: x\n")), "chapter.scop: there is no such word")
	refused("the built-in one", e.uploadFile(t, "dora", files, "file", "en.yaml", nil), "en is built in")
	refused("no file", e.postFile(t, "dora", files, nil, "file", "", nil), "choose a file")
	del := func(user, code string) *httptest.ResponseRecorder {
		return e.do(t, user, "POST", files+"/delete", url.Values{"code": {code}}, nil)
	}
	refused("one in use", del("dora", "de"), "still used by: acme")
	for _, code := range []string{"en", "fr", "../brands/acme"} {
		if rec := del("dora", code); rec.Code != http.StatusNotFound {
			t.Errorf("a deletion of %s: %d", code, rec.Code)
		}
	}
	for _, name := range []string{"fr.yaml", "de", "acme.yaml"} {
		if rec := e.do(t, "dora", "GET", files+"/"+name, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("a download of %s: %d", name, rec.Code)
		}
	}
	if e.mainHead(t) != at {
		t.Error("a refusal made a commit")
	}
	if rec := del("dora", "nl"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != brandsPath+"#languages" {
		t.Errorf("a deletion: %d", rec.Code)
	}
	if got := langRows(brandsPage(t, e, "")); got != "en|0|1- de|0|1-" {
		t.Errorf("after the deletion: %q", got)
	}
}

// The preview, its list of chapters and the ZIP are in the brand's language. The
// document control on the Issue page, which the team reads, stays English.
func TestPreviewLanguage(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	preview := func() string {
		t.Helper()
		rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil)
		if rec.Code != 200 {
			t.Fatalf("the preview: %d", rec.Code)
		}
		noInline(t, "the preview", rec.Body.String())
		return rec.Body.String()
	}
	toc := func(titles ...string) string {
		out := ""
		for i, a := range []string{"summary", "scope", "findings"} {
			out += `<a class="flush" href="#rp-` + a + `"><span class="mono tocn">` + string(rune('1'+i)) + `</span><span class="clip" title="` + titles[i] + `">` + titles[i] + `</span></a>`
		}
		return out
	}
	wantAll(t, "in English", preview(), toc("Executive summary", "Scope and overview", "Findings"), `<h1 id="rp-scope">Scope and overview</h1>`)
	e.languages(t, map[string]string{"de.yaml": "chapter.summary: Zusammenfassung\nchapter.scope: Umfang & Überblick\nchapter.contents: Inhalt\nseverity.high: hoch\nfinding.severity: Schweregrad\n"})
	e.brands(t, map[string]string{"default.yaml": acmeBrand + "language: de\n"})
	b := preview()
	wantAll(t, "in German", b, toc("Zusammenfassung", "Umfang &amp; Überblick", "Findings"), `<h1 id="rp-scope">Umfang &amp; Überblick</h1>`, `<h1 class="unnumbered">Inhalt</h1>`, "<h2>Contents</h2>")
	rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"zip"}, "finding": {fdir}}, nil)
	if rec.Code != 200 {
		t.Fatalf("the HTML ZIP: %d", rec.Code)
	}
	if x := zipText(t, rec.Body.Bytes(), "acme/index.html"); !strings.Contains(x, `<html lang="de">`) || !strings.Contains(x, "<th>Schweregrad</th>") {
		t.Errorf("the HTML ZIP:\n%s", x)
	}
	if b := e.do(t, "dora", "GET", issuePath+"?finding="+fdir, nil, nil).Body.String(); !strings.Contains(b, "<th>Version</th><th>Status</th><th>Date</th><th>Author</th><th>Change</th>") {
		t.Error("the document control on the Issue page is not in English")
	}
	if rec := e.pressIssue(t, "dora", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
	e.jobEnded(t, "dora")
	if b := e.do(t, "alice", "GET", issuedPath+"0.1", nil, nil).Body.String(); !strings.Contains(b, `<h1 id="rp-scope">Umfang &amp; Überblick</h1>`) {
		t.Errorf("the issued report is not in German:\n%s", b)
	}
}

// zipText is the file name of a ZIP.
func zipText(t *testing.T, data []byte, name string) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := fs.ReadFile(zr, name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Brands are a director's, as the destinations are (in the simple workflow
// everyone has those rights), and only where exporting is on.
func TestBrandsDirectorsOnly(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "dora", "GET", brandsPath, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("exporting is off: %d", rec.Code)
	}
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	e.brands(t, map[string]string{"acme.yaml": acmeBrand})
	for _, u := range []string{"alice", "bob"} {
		for what, rec := range map[string]*httptest.ResponseRecorder{
			"the page": e.do(t, u, "GET", brandsPath, nil, nil),
			"a save":   sendBrand(t, e, u, brandFields("new", "1", "id", "mine"), nil),
			"a delete": e.do(t, u, "POST", brandsPath+"/delete", url.Values{"id": {"acme"}}, nil),
		} {
			if rec.Code != http.StatusForbidden || rec.Body.String() != "only a director can edit brands\n" {
				t.Errorf("%s, %s: %d %q", u, what, rec.Code, rec.Body.String())
			}
		}
	}
	if e.brandOnDisk(t, "acme.yaml") != acmeBrand || e.brandOnDisk(t, "mine.yaml") != "" {
		t.Error("a refused user changed a brand")
	}

	e = setupSimple(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	if rec := sendBrand(t, e, "ben", brandFields("new", "1"), nil); rec.Code != http.StatusSeeOther || e.mainCommit(t) != "ben|brands: save acme" {
		t.Errorf("the simple workflow: %d, the last commit %q", rec.Code, e.mainCommit(t))
	}
	if rec := e.uploadFile(t, "ben", brandsPath+"/languages", "file", "de.yaml", nil); rec.Code != http.StatusSeeOther || e.mainCommit(t) != "ben|languages: save de" {
		t.Errorf("a language in the simple workflow: %d, the last commit %q", rec.Code, e.mainCommit(t))
	}
}
