package export

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// The PDF is made without LaTeX's soul package, which is not in every
// installation: struck text is then plain.
func TestPDFWithoutSoul(t *testing.T) {
	dir := t.TempDir()
	tex := themeTeX(t, dir, "<p>an <del>old</del> password</p>")
	if !strings.Contains(tex, `\st{old}`) {
		t.Fatal("pandoc strikes text another way: this test shows nothing")
	}
	if strings.Count(tex, "{soul.sty}") != 1 {
		t.Fatal("the theme does not ask for soul once")
	}
	typeset(t, dir, strings.Replace(tex, "{soul.sty}", "{no-such-package.sty}", 1))
}

// An older pandoc (3.1.11 is one) writes a picture without \pandocbounded, which
// newer ones put around it: it fits the page all the same.
func TestPDFPicturesOfOlderPandoc(t *testing.T) {
	bounded := regexp.MustCompile(`\\pandocbounded\{\\includegraphics\[[^\]]*\]\{([^}]*)\}\}`)
	for name, c := range map[string]struct {
		w, h  int
		pages string
	}{"a wide one": {4000, 900, "3"}, "a high one": {1080, 20000, "4"}, "a small one": {72, 72, "3"}} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			in := input(t)
			in.Findings = []*finding.Finding{mk(t, "F-001", "High", "low", "complete", map[string]string{"Impact": "![s](attachments/shot.png)\n\nThe end."})}
			in.Attachment = func(*finding.Finding, string) ([]byte, bool) { return pictureOf(t, c.w, c.h), true }
			in.strictImages, in.imageSrc = true, (&pictures{dir: dir}).add
			tex := themeTeX(t, dir, Report(in))
			old := bounded.ReplaceAllString(tex, `\includegraphics{$1}`)
			if strings.Contains(old, `\pandocbounded{`) || !strings.Contains(old, `\includegraphics{picture-1.png}`) {
				t.Fatal("pandoc writes a picture another way: this test shows nothing")
			}
			if wide := typeset(t, dir, old); len(wide) != 0 {
				t.Errorf("runs off the page:\n%s", strings.Join(wide, "\n"))
			}
			log, err := os.ReadFile(filepath.Join(dir, "report.log"))
			if err != nil {
				t.Fatal(err)
			}
			if m := regexp.MustCompile(`Output written on \S+ \((\d+) pages?`).FindStringSubmatch(string(log)); m == nil || m[1] != c.pages {
				t.Errorf("%v pages, want %s", m, c.pages)
			}
			if strings.Contains(string(log), `Overfull \vbox`) {
				t.Error("the picture is higher than its page")
			}
		})
	}
}
