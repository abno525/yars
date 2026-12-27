package export

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/image/bmp"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// A BMP or WebP attachment a push or an earlier version stored is shown in
// every export as a PNG, also in the PDF's report (which keeps only pictures
// that decode), and whatever the file's name says.
func TestStoredBMPAndWebPShowInExports(t *testing.T) {
	var b bytes.Buffer
	if err := bmp.Encode(&b, image.NewRGBA(image.Rect(0, 0, 3, 2))); err != nil {
		t.Fatal(err)
	}
	webp, err := base64.StdEncoding.DecodeString("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"attachments/a.bmp": b.Bytes(), "attachments/b.webp": webp, "attachments/c.png": webp, "attachments/bad.bmp": b.Bytes()[:40]}
	in := input(t)
	in.Findings = in.Findings[:1]
	in.Findings[0].SetSection("Impact", "![one](attachments/a.bmp)\n\n![two](attachments/b.webp)\n\n![three](attachments/c.png)\n\n![four](attachments/bad.bmp)")
	in.Attachment = func(_ *finding.Finding, rel string) ([]byte, bool) {
		data, ok := files[rel]
		return data, ok
	}
	uri := regexp.MustCompile(`<img src="data:image/png;base64,([^"]+)" alt="(one|two|three)" />`)
	check := func(what, x string) {
		t.Helper()
		ms := uri.FindAllStringSubmatch(x, -1)
		if len(ms) != 3 {
			t.Fatalf("%s: %d of 3 pictures shown:\n%s", what, len(ms), x[strings.Index(x, "Impact"):])
		}
		for _, m := range ms {
			raw, err := base64.StdEncoding.DecodeString(m[1])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := png.Decode(bytes.NewReader(raw)); err != nil {
				t.Errorf("%s: picture %s is no PNG: %v", what, m[2], err)
			}
		}
		// one that cannot be read is left out, as before
		if !strings.Contains(x, "<em>[image removed: four]</em>") || strings.Contains(x, "image/bmp") || strings.Contains(x, "image/webp") {
			t.Errorf("%s: the broken picture, or a type no export reads, is in:\n%s", what, x[strings.Index(x, "Impact"):])
		}
	}
	check("XHTML", XHTML(in, false))
	in.strictImages = true
	check("Report", Report(in))

	// the HTML ZIP and a Confluence page name the converted file .png
	in.strictImages = false
	var names []string
	in.imageSrc = func(_ *finding.Finding, rel, ct string, data []byte) string {
		if _, err := png.Decode(bytes.NewReader(data)); err != nil || ct != "image/png" {
			t.Errorf("%s handed on as %s: %v", rel, ct, err)
		}
		names = append(names, rel)
		return rel
	}
	XHTML(in, false)
	if got := strings.Join(names, " "); got != "attachments/a.bmp.png attachments/b.webp.png attachments/c.png.png" {
		t.Errorf("names handed on: %s", got)
	}
}

// filesOf is an Input.Attachment that reads files by their name.
func filesOf(files map[string][]byte) func(*finding.Finding, string) ([]byte, bool) {
	return func(_ *finding.Finding, rel string) ([]byte, bool) {
		b, ok := files[strings.TrimPrefix(rel, "attachments/")]
		return b, ok
	}
}

// A file is shown as the picture its bytes are, whatever its name says: one an
// earlier version stored without a picture's ending is in every document. A
// text called x.png is none, and its text is in no document.
func TestPictureIsWhatItsBytesAre(t *testing.T) {
	var jpg, moving bytes.Buffer
	if err := jpeg.Encode(&jpg, image.NewGray(image.Rect(0, 0, 8, 6)), nil); err != nil {
		t.Fatal(err)
	}
	if err := gif.Encode(&moving, image.NewGray(image.Rect(0, 0, 8, 6)), nil); err != nil {
		t.Fatal(err)
	}
	shot := pictureOf(t, 8, 6)
	files := map[string][]byte{"photo.jfif": jpg.Bytes(), "photo.jpe": jpg.Bytes(), "scan": shot, "shot.txt": shot, "loop.dat": moving.Bytes(), "shot.png": shot,
		"x.png": []byte("password=secret\n"), "notes.txt": []byte("password=secret\n"), "page.png": []byte("<html><body>password=secret</body></html>")}
	// each picture's type, and its name in the HTML ZIP and in Confluence
	want := map[string][2]string{"photo.jfif": {"image/jpeg", "photo.jpg"}, "photo.jpe": {"image/jpeg", "photo.jpg"}, "scan": {"image/png", "scan.png"},
		"shot.txt": {"image/png", "shot.png"}, "loop.dat": {"image/gif", "loop.gif"}, "shot.png": {"image/png", "shot.png"}}
	in := oneFinding(t)
	var body strings.Builder
	for _, name := range slices.Sorted(maps.Keys(files)) {
		body.WriteString("![" + name + "](attachments/" + name + ")\n\n")
	}
	in.Findings[0].SetSection("Impact", body.String())
	in.Attachment = filesOf(files)
	z, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	zipped := unzip(t, z.Data)
	c := &fakeConfluence{pages: map[string]*fakePage{}}
	r, e := confSetup(t, c)
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	page := c.writes[len(c.writes)-1]
	docs := map[string]string{"the report": Report(in), "the preview": Preview(in), "XHTML": XHTML(in, false), "the HTML ZIP": zipped["acme/index.html"], "Confluence": page}
	for name, data := range files {
		w, picture := want[name]
		for where, x := range docs {
			if gone := strings.Contains(x, "[image removed: "+name+"]"); gone == picture {
				t.Errorf("%s, %s: removed %v", where, name, gone)
			}
		}
		if !picture {
			continue
		}
		uri := `<img src="data:` + w[0] + ";base64," + base64.StdEncoding.EncodeToString(data) + `" alt="` + name + `"`
		for _, where := range []string{"the report", "the preview", "XHTML"} {
			if !strings.Contains(docs[where], uri) {
				t.Errorf("%s: no %s of the type %s", where, name, w[0])
			}
		}
		if !strings.Contains(docs["the HTML ZIP"], `<img src="images/F-001-`+w[1]+`" alt="`+name+`"`) || zipped["acme/images/F-001-"+w[1]] != string(data) {
			t.Errorf("the HTML ZIP: %s is not images/F-001-%s; files %v", name, w[1], keys(zipped))
		}
		if a := c.pages["1"].Attachments["F-001-"+w[1]]; a == nil || a.Type != w[0] || !bytes.Equal(a.Data, data) ||
			!strings.Contains(page, `ac:alt="`+name+`"><ri:attachment ri:filename="F-001-`+w[1]+`"`) {
			t.Errorf("Confluence: %s is not F-001-%s: %+v", name, w[1], a)
		}
	}
	for where, x := range docs {
		if strings.Contains(x, "password=secret") || strings.Contains(x, base64.StdEncoding.EncodeToString(files["x.png"])) {
			t.Errorf("%s has the text of a file", where)
		}
	}
}

// Pictures of one document whose names would be the same, or the same but for
// their capitals, each keep their own bytes in the HTML ZIP and in Confluence.
// One that is shown twice is there once.
func TestPicturesOfOneName(t *testing.T) {
	var b bytes.Buffer
	if err := bmp.Encode(&b, image.NewRGBA(image.Rect(0, 0, 3, 2))); err != nil {
		t.Fatal(err)
	}
	converted, _, err := store.PNGOf(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"shot.bmp": b.Bytes(), "shot.bmp.png": pictureOf(t, 30, 8), "Login.png": pictureOf(t, 12, 5), "login.png": pictureOf(t, 5, 12), "copy.png": pictureOf(t, 7, 7), "COPY.png": pictureOf(t, 7, 7)}
	want := map[string][]byte{"shot.bmp": converted, "shot.bmp.png": files["shot.bmp.png"], "Login.png": files["Login.png"], "login.png": files["login.png"], "copy.png": files["copy.png"], "COPY.png": files["copy.png"]}
	in := oneFinding(t)
	in.Findings[0].SetSection("Impact", "![shot.bmp](attachments/shot.bmp)\n\n![shot.bmp.png](attachments/shot.bmp.png)\n\n![Login.png](attachments/Login.png)\n\n"+
		"![login.png](attachments/login.png)\n\n![copy.png](attachments/copy.png)\n\n![COPY.png](attachments/COPY.png)\n\n![shot.bmp.png](attachments/shot.bmp.png)")
	in.Attachment = filesOf(files)
	check := func(where, x string, shown *regexp.Regexp, file func(name string) []byte, n int) {
		t.Helper()
		seen := map[string]bool{}
		ms := shown.FindAllStringSubmatch(x, -1)
		for _, m := range ms {
			name, alt := m[1], m[2]
			if seen[strings.ToLower(name)] = true; !bytes.Equal(file(name), want[alt]) {
				t.Errorf("%s: %s is shown as %s, which is another picture", where, alt, name)
			}
		}
		if len(ms) != 7 || len(seen) != 5 || n != 5 {
			t.Errorf("%s: %d pictures shown, %d names, %d files; want 7, 5 and 5", where, len(ms), len(seen), n)
		}
	}
	z, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	zipped := unzip(t, z.Data)
	check("the HTML ZIP", zipped["acme/index.html"], regexp.MustCompile(`<img src="images/([^"]*)" alt="([^"]*)"`), func(name string) []byte { return []byte(zipped["acme/images/"+name]) }, len(zipped)-1)

	c := &fakeConfluence{pages: map[string]*fakePage{}}
	r, e := confSetup(t, c)
	res, err := r.Run(context.Background(), e, in)
	if err != nil {
		t.Fatal(err)
	}
	held := c.pages["1"].Attachments
	inPage := regexp.MustCompile(`ri:filename="([^"]*)"`)
	alts := regexp.MustCompile(`<ac:image ac:alt="([^"]*)"><ri:attachment ri:filename="([^"]*)"`)
	page := alts.ReplaceAllString(c.writes[len(c.writes)-1], `<shown name="$2" alt="$1"`)
	if inPage.MatchString(page) {
		t.Fatalf("a picture is written in another way:\n%s", page)
	}
	file := func(name string) []byte {
		if a := held[name]; a != nil {
			return a.Data
		}
		return nil
	}
	check("Confluence", page, regexp.MustCompile(`<shown name="([^"]*)" alt="([^"]*)"`), file, len(held))
	// sent again, nothing is uploaded and none is taken for one no longer shown
	c.calls, in.Known = nil, map[string]Remote{"F-001": res.Items[0].Remote}
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if len(c.calls) != 3 || len(held) != 5 {
		t.Errorf("sent again: calls %v, %d files", c.calls, len(held))
	}
}
