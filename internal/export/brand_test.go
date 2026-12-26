package export

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// logoPNG is a whole PNG of w by h pixels (one byte a pixel when decoded).
func logoPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewPaletted(image.Rect(0, 0, w, h), color.Palette{color.RGBA{16, 42, 67, 255}, color.White})
	for x := 0; x < w; x += 2 {
		img.SetColorIndex(x, h/2, 1)
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// pngHeader is a PNG that ends after its header, which claims w by h pixels.
func pngHeader(w, h uint32) []byte {
	head := []byte("IHDR")
	head = binary.BigEndian.AppendUint32(head, w)
	head = binary.BigEndian.AppendUint32(head, h)
	head = append(head, 8, 6, 0, 0, 0)
	b := binary.BigEndian.AppendUint32([]byte("\x89PNG\r\n\x1a\n"), uint32(len(head)-4))
	return binary.BigEndian.AppendUint32(append(b, head...), crc32.ChecksumIEEE(head))
}

const acmeBrand = "name: ACME Security\ncover: \"#102A43\"\naccent: \"#F2C230\"\nclassification: ACME RESTRICTED\n"

// brandsDir is a brands folder in a folder of its own, with these files.
func brandsDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := BrandsDir(t.TempDir())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		writeFile(t, dir, name, body, 0o644)
	}
	return dir
}

// A brand file holds a name, two colours and a classification; what is wrong
// with one is said with the key it is about.
func TestParseBrand(t *testing.T) {
	yaml := func(name, cover, accent, rest string) string {
		return "name: " + name + "\ncover: " + cover + "\naccent: " + accent + "\n" + rest
	}
	const c, a = `"#102A43"`, `"#F2C230"`
	for _, g := range []struct {
		body string
		want Brand
	}{
		{acmeBrand, Brand{ID: "acme", Name: "ACME Security", Cover: "#102A43", Accent: "#F2C230", Classification: "ACME RESTRICTED"}},
		// any case, with or without the #; digits only are no number
		{yaml("A", `"#abcdef"`, "f26b1d", ""), Brand{ID: "acme", Name: "A", Cover: "#ABCDEF", Accent: "#F26B1D"}},
		{yaml("A", "001122", "1e2345", `classification: ""`), Brand{ID: "acme", Name: "A", Cover: "#001122", Accent: "#1E2345"}},
		{yaml(strings.Repeat("é", 60), c, a, "classification: "+strings.Repeat("é", 40)), Brand{ID: "acme", Name: strings.Repeat("é", 60), Cover: "#102A43", Accent: "#F2C230", Classification: strings.Repeat("é", 40)}},
		// the language's file is not opened; what is the default is not kept
		{yaml("A", c, a, "language: pt-br\ndate_format: DD.MM.YYYY\n"), Brand{ID: "acme", Name: "A", Cover: "#102A43", Accent: "#F2C230", Language: "pt-br", DateFormat: "DD.MM.YYYY"}},
		{yaml("A", c, a, "language: no\ndate_format: \"\"\n"), Brand{ID: "acme", Name: "A", Cover: "#102A43", Accent: "#F2C230", Language: "no"}},
		{yaml("A", c, a, "language: en\ndate_format: YYYY-MM-DD\npage_per_finding: true\n"), Brand{ID: "acme", Name: "A", Cover: "#102A43", Accent: "#F2C230"}},
		{yaml("A", c, a, "page_per_finding:\n"), Brand{ID: "acme", Name: "A", Cover: "#102A43", Accent: "#F2C230"}},
		{yaml("A", c, a, "page_per_finding: false\n"), Brand{ID: "acme", Name: "A", Cover: "#102A43", Accent: "#F2C230", PagePerFinding: new(bool)}},
	} {
		got, err := ParseBrand("acme.yaml", []byte(g.body))
		if err != nil || got.ID != g.want.ID || got.Name != g.want.Name || got.Cover != g.want.Cover || got.Accent != g.want.Accent || got.Classification != g.want.Classification ||
			got.Language != g.want.Language || got.DateFormat != g.want.DateFormat || got.Logo != nil || got.Words != nil {
			t.Errorf("%q:\n got %+v %v\nwant %+v", g.body, got, err, g.want)
		}
		if own := g.want.PagePerFinding == nil; got.OwnPages() != own || (got.PagePerFinding == nil) != own {
			t.Errorf("%q: a page for each finding: %v, the key: %v", g.body, got.OwnPages(), got.PagePerFinding)
		}
	}

	const (
		ids    = "brand ids are lowercase letters, digits, - and _ (the file is <id>.yaml)"
		quotes = `write it in quotes, like "#102A43"`
		digits = `six hex digits, like "#102A43"`
	)
	for _, b := range []struct{ file, body, want string }{
		{"Acme.yaml", acmeBrand, ids},
		{"acme.yml", acmeBrand, ids},
		{".yaml", acmeBrand, ids},
		{"../acme.yaml", acmeBrand, ids},
		{strings.Repeat("a", 41) + ".yaml", acmeBrand, ids},
		{"acme.yaml", acmeBrand + "colour: red\n", "yaml: unmarshal errors:\n  line 5: field colour not found"},
		{"acme.yaml", acmeBrand + "logo: x.png\n", "yaml: unmarshal errors:\n  line 5: field logo not found"},
		{"acme.yaml", acmeBrand + "---\n" + acmeBrand, "a brand file is one YAML document"},
		{"acme.yaml", "", "name: one line of 1 to 60 characters"},
		{"acme.yaml", yaml(`" "`, c, a, ""), "name: one line of 1 to 60 characters"},
		{"acme.yaml", yaml(`"a\nb"`, c, a, ""), "name: one line of 1 to 60 characters"},
		{"acme.yaml", yaml(`"a\0b"`, c, a, ""), "name: one line of 1 to 60 characters"},
		{"acme.yaml", yaml(strings.Repeat("é", 61), c, a, ""), "name: one line of 1 to 60 characters"},
		// an unquoted # starts a comment
		{"acme.yaml", yaml("A", "#102A43", a, ""), "cover: " + quotes},
		{"acme.yaml", yaml("A", c, "#102A43", ""), "accent: " + quotes},
		{"acme.yaml", "name: A\naccent: " + a + "\n", "cover: " + quotes},
		{"acme.yaml", yaml("A", `"#12345"`, a, ""), "cover: " + digits},
		{"acme.yaml", yaml("A", `"##102A4"`, a, ""), "cover: " + digits},
		{"acme.yaml", yaml("A", `"#102A43}"`, a, ""), "cover: " + digits},
		{"acme.yaml", yaml("A", c, "navy", ""), "accent: " + digits},
		{"acme.yaml", yaml("A", c, a, `classification: "a\nb"`), "classification: one line of at most 40 characters"},
		{"acme.yaml", yaml("A", c, a, "classification: "+strings.Repeat("é", 41)), "classification: one line of at most 40 characters"},
		{"acme.yaml", yaml("A", c, a, "language: DE\n"), "language: a code like de or pt-br"},
		{"acme.yaml", yaml("A", c, a, "language: ../de\n"), "language: a code like de or pt-br"},
		{"acme.yaml", yaml("A", c, a, "date_format: D.M.YYYY\n"), "date_format: one of YYYY-MM-DD, DD.MM.YYYY, DD/MM/YYYY, MM/DD/YYYY"},
		{"acme.yaml", yaml("A", c, a, "page_per_finding: maybe\n"), "yaml: unmarshal errors:\n  line 4: cannot unmarshal"},
	} {
		if got, err := ParseBrand(b.file, []byte(b.body)); err == nil || !strings.HasPrefix(err.Error(), b.want) {
			t.Errorf("%s %q:\n got %+v %v\nwant %s", b.file, b.body, got, err, b.want)
		}
	}
}

// A logo is a whole PNG of at most 1 MB and 4096 pixels on a side. Its size is
// read from its header before anything is decoded.
func TestCheckLogo(t *testing.T) {
	ok := logoPNG(t, 300, 80)
	pad := func(n int) []byte { return append(bytes.Clone(ok), make([]byte, n-len(ok))...) }
	for name, b := range map[string][]byte{"a PNG": ok, "1 MB": pad(MaxLogo), "4096 on both sides": logoPNG(t, 4096, 4096)} {
		if err := CheckLogo(b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, image.NewRGBA(image.Rect(0, 0, 30, 8)), nil); err != nil {
		t.Fatal(err)
	}
	const unread, large = "logo: cannot be read as a PNG", "logo: at most 4096 pixels on a side"
	for _, b := range []struct {
		name string
		data []byte
		want string
	}{
		{"nothing", nil, unread},
		{"text", []byte("a logo"), unread},
		{"a JPEG", jpg.Bytes(), unread},
		{"half a PNG", ok[:len(ok)/2], unread},
		{"over 1 MB", pad(MaxLogo + 1), "logo: at most 1 MB"},
		{"too high", logoPNG(t, 8, 4097), large},
		{"too wide", logoPNG(t, 4097, 8), large},
		// decoded, this one would be a PNG that cannot be read
		{"a header alone", pngHeader(60000, 60000), large},
	} {
		if err := CheckLogo(b.data); err == nil || err.Error() != b.want {
			t.Errorf("%s: %v, want %s", b.name, err, b.want)
		}
	}
}

func TestLoadBrands(t *testing.T) {
	logo := string(logoPNG(t, 30, 8))
	dir := brandsDir(t, map[string]string{
		"zeta.yaml":   acmeBrand, // the same name as acme: by its id
		"acme.yaml":   acmeBrand,
		"acme.png":    logo,
		"early.yaml":  strings.Replace(acmeBrand, "ACME", "abc", 1),
		"broken.yaml": "name: Broken\ncover: #102A43\n",
		"nologo.yaml": acmeBrand,
		"nologo.png":  "no picture",
		"lone.png":    logo,
		"README.md":   "not a brand",
		// a list reads no logo further than its header: OpenBrand does
		"cut.yaml": strings.Replace(acmeBrand, "ACME", "Last", 1),
		"cut.png":  logo[:len(logo)-16],
	})
	bs, errs := LoadBrands(dir)
	var ids []string
	for _, b := range bs {
		ids = append(ids, b.ID)
	}
	if got := strings.Join(ids, " "); got != "early acme zeta cut" {
		t.Fatalf("brands %s", got)
	}
	if b, err := OpenBrand(dir, "cut"); err == nil || err.Error() != "brand cut: cut.png: logo: cannot be read as a PNG" {
		t.Fatalf("a logo that is cut off: %+v %v", b.ID, err)
	}
	if string(bs[1].Logo) != logo || bs[0].Logo != nil || bs[2].Logo != nil {
		t.Fatal("a logo is missing or at another brand")
	}
	var lines []string
	for _, err := range errs {
		lines = append(lines, err.Error())
	}
	if got, want := strings.Join(lines, "\n"), `broken.yaml: cover: write it in quotes, like "#102A43"`+"\nlone.png: there is no lone.yaml\nnologo.png: logo: cannot be read as a PNG"; got != want {
		t.Fatalf("errors:\n%s\nwant:\n%s", got, want)
	}
	if bs, errs := LoadBrands(filepath.Join(dir, "none")); bs != nil || errs != nil {
		t.Fatalf("a missing folder: %v %v", bs, errs)
	}
}

// A report never falls back to another brand than the one its engagement
// names: one that is missing or broken is an error, the brand "default" too.
// Only an engagement that names none, where there is no "default", gets
// YARS's own report.
func TestOpenBrand(t *testing.T) {
	root := t.TempDir()
	dir := BrandsDir(root)
	if b, err := OpenBrand(dir, ""); err != nil || b.ID != "" || b.title() != "YARS" || b.class() != "CONFIDENTIAL" {
		t.Fatalf("no folder: %+v %v", b, err)
	}
	logo := string(logoPNG(t, 30, 8))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "acme.yaml", acmeBrand, 0o644)
	writeFile(t, dir, "acme.png", logo, 0o644)
	writeFile(t, dir, "plain.yaml", strings.Replace(acmeBrand, "ACME RESTRICTED", `""`, 1), 0o644)
	writeFile(t, dir, "broken.yaml", "name: Broken\n", 0o644)
	writeFile(t, dir, "nologo.yaml", acmeBrand, 0o644)
	writeFile(t, dir, "nologo.png", "no picture", 0o644)
	writeFile(t, filepath.Dir(dir), "evil.yaml", acmeBrand, 0o644)

	if b, err := OpenBrand(dir, ""); err != nil || b.ID != "" {
		t.Fatalf("no default: %+v %v", b, err)
	}
	if b, err := OpenBrand(dir, "acme"); err != nil || b.ID != "acme" || b.title() != "ACME Security" || b.class() != "ACME RESTRICTED" || string(b.Logo) != logo {
		t.Fatalf("acme: %+v %v", b, err)
	}
	// a brand's empty classification prints none
	if b, err := OpenBrand(dir, "plain"); err != nil || b.class() != "" || b.Logo != nil {
		t.Fatalf("plain: %+v %v", b, err)
	}
	refused := func(id, want string) {
		t.Helper()
		if b, err := OpenBrand(dir, id); err == nil || err.Error() != want || b.ID != "" {
			t.Errorf("%q: %+v %v\nwant %s", id, b, err, want)
		}
	}
	refused("gone", "brand gone: .yars/brands/gone.yaml not found")
	refused("default", "brand default: .yars/brands/default.yaml not found")
	refused("broken", `brand broken: broken.yaml: cover: write it in quotes, like "#102A43"`)
	refused("nologo", "brand nologo: nologo.png: logo: cannot be read as a PNG")
	// checked before a path is made of it: ../evil.yaml is a good brand file
	refused("../evil", `brand "../evil" is not the id of a brand`)
	refused("Acme", `brand "Acme" is not the id of a brand`)

	writeFile(t, dir, "default.yaml", strings.Replace(acmeBrand, "ACME Security", "The firm", 1), 0o644)
	for _, id := range []string{"", "default"} {
		if b, err := OpenBrand(dir, id); err != nil || b.ID != "default" || b.Name != "The firm" {
			t.Fatalf("default as %q: %+v %v", id, b, err)
		}
	}
	writeFile(t, dir, "default.yaml", "name: The firm\n", 0o644)
	refused("", `brand default: default.yaml: cover: write it in quotes, like "#102A43"`)
}

// Whatever two colours a brand has, its text can be read: the contrast of
// what is written on the cover, and of the headings on white paper, is at
// least 4.5 (WCAG AA).
func TestPaletteReadable(t *testing.T) {
	hex := regexp.MustCompile(`^[0-9A-F]{6}$`)
	for _, cover := range []string{"#FFFFFF", "#000000", "#777777", "#13233F", "#F2C230"} {
		for _, accent := range []string{"#FFFFFF", "#000000", "#F26B1D"} {
			p := Brand{ID: "acme", Cover: cover, Accent: accent}.Palette()
			if "#"+p.Cover != cover || "#"+p.Accent != accent {
				t.Errorf("%s %s: the brand's own colours are %s %s", cover, accent, p.Cover, p.Accent)
			}
			for what, c := range map[string][2]string{"Text": {p.Text, p.Cover}, "Faint": {p.Faint, p.Cover}, "Mark": {p.Mark, p.Cover}, "Ink": {p.Ink, "FFFFFF"}} {
				if got := contrast(rgbOf(c[0]), rgbOf(c[1])); got < 4.5 {
					t.Errorf("%s %s: %s %s on %s has a contrast of %.2f", cover, accent, what, c[0], c[1], got)
				}
			}
			for _, c := range []string{p.Text, p.Faint, p.Rule, p.Mark, p.Ink} {
				if !hex.MatchString(c) {
					t.Errorf("%s %s: %q is not six hex digits", cover, accent, c)
				}
			}
		}
	}
	// known values: white on black, and a brand whose own colours can be read
	if got := contrast(rgbOf("FFFFFF"), rgbOf("000000")); got < 20.99 || got > 21.01 {
		t.Errorf("white on black: %.2f", got)
	}
	want := Palette{Cover: "13233F", Accent: "F26B1D", Text: "FFFFFF", Faint: "C4C8CF", Rule: "4E5A6F", Mark: "F26B1D", Ink: "13233F"}
	if got := (Brand{ID: "acme", Cover: "#13233F", Accent: "#F26B1D"}).Palette(); got != want {
		t.Errorf("palette %+v, want %+v", got, want)
	}
	// the zero Brand has no colours: the theme keeps its own
	if got := (Brand{}).Palette(); got != (Palette{}) {
		t.Errorf("the zero Brand: %+v", got)
	}
}
