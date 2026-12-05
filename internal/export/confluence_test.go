package export

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// Pictures that don't decode are left out of a PDF (xelatex would fail on
// them); other formats keep them.
func TestPDFDropsBrokenImages(t *testing.T) {
	in := imageInput(t, "http://x/y.png")
	in.strictImages = true
	if x := XHTML(in, false); strings.Contains(x, "data:image/png") || strings.Count(x, "image removed") != 3 {
		t.Fatalf("broken image kept:\n%s", x)
	}
}

// The PDF reads a picture's size before it decodes it: a file of a few
// kilobytes can hold gigabytes of pixels. One over 16 megapixels is left out
// as a broken one is; the other formats, which decode nothing, keep it.
func TestPDFLeavesOutHugeImages(t *testing.T) {
	// whole pictures of two colours, a byte a pixel when decoded
	pic := func(w, h int) []byte {
		t.Helper()
		var b bytes.Buffer
		if err := png.Encode(&b, image.NewPaletted(image.Rect(0, 0, w, h), color.Palette{color.Black, color.White})); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	files := map[string][]byte{"attachments/at.png": pic(4096, 4096), "attachments/over.png": pic(4096, 4097)}
	in := input(t)
	in.Findings = in.Findings[:1]
	in.Findings[0].SetSection("Impact", "![at](attachments/at.png)\n\n![over](attachments/over.png)")
	in.Attachment = func(_ *finding.Finding, rel string) ([]byte, bool) {
		data, ok := files[rel]
		return data, ok
	}
	shown := func(x string) string { // the pictures' tags, without their bytes
		return regexp.MustCompile(`base64,[^"]*`).ReplaceAllString(x[strings.Index(x, "Impact"):], "base64,…")
	}
	in.strictImages = true
	if x := Report(in); !strings.Contains(x, `alt="at" />`) || !strings.Contains(x, "<em>[image removed: over]</em>") {
		t.Fatalf("PDF: the picture at the limit is not shown, or the one over it is:\n%s", shown(x))
	}
	in.strictImages = false
	if x := XHTML(in, false); strings.Contains(x, "image removed") {
		t.Fatalf("HTML: a picture is left out:\n%s", shown(x))
	}

	// one picture is decoded at a time, also beside a BMP or WebP conversion
	in.strictImages = true
	release := store.DecodeSlot()
	held := true
	defer func() {
		if held {
			release()
		}
	}()
	done := make(chan string, 1)
	go func() { done <- Report(in) }()
	select {
	case <-done:
		t.Fatal("a picture was decoded while another was")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	held = false
	select {
	case x := <-done:
		if !strings.Contains(x, `alt="at" />`) {
			t.Fatalf("after the wait the picture is not shown:\n%s", shown(x))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the waiting picture was never decoded")
	}
}
