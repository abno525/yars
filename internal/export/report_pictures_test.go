package export

import (
	"bytes"
	"context"
	"encoding/base64"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// dataURI is how a document holds a PNG of its own.
func dataURI(b []byte) string {
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(b)
}

// reportPictures reads the report pictures files has by their name.
func reportPictures(files map[string][]byte) func(string) ([]byte, bool) {
	return func(rel string) ([]byte, bool) {
		b, ok := files[strings.TrimPrefix(rel, "attachments/")]
		return b, ok
	}
}

func TestReportSectionPictures(t *testing.T) {
	a, b := pictureOf(t, 4, 4), pictureOf(t, 6, 6)
	in := input(t)
	in.Report = []ReportText{{Name: "Executive summary", Body: "Sum ![one](attachments/a.png)"}, {Name: "Scope", Body: "![two](attachments/b.png)"}}
	reads := 0
	read := reportPictures(map[string][]byte{"a.png": a, "b.png": b})
	in.ReportAttachment = func(rel string) ([]byte, bool) { reads++; return read(rel) }
	x := Report(in)
	one, two := `<img src="`+dataURI(a)+`" alt="one" />`, `<img src="`+dataURI(b)+`" alt="two" />`
	summary, scope := strings.Index(x, `id="rp-summary"`), strings.Index(x, `id="rp-scope"`)
	if i := strings.Index(x, one); i < summary || i > scope {
		t.Errorf("the summary's picture is at %d, the chapter at %d to %d", i, summary, scope)
	}
	if i := strings.Index(x, two); i < scope {
		t.Errorf("the scope's picture is at %d, the chapter at %d", i, scope)
	}
	if n := strings.Count(x, "<img"); n != 2 || reads != 2 {
		t.Errorf("%d pictures, read %d times", n, reads)
	}
	if x := XHTML(in, false); !strings.Contains(x, one) || !strings.Contains(x, two) {
		t.Errorf("xhtml:\n%s", x)
	}
	if x := Preview(in); strings.Count(x, "<img") != 2 || !strings.Contains(x, dataURI(a)) {
		t.Errorf("preview:\n%s", x)
	}
}

func TestReportSectionPictureGone(t *testing.T) {
	in := input(t)
	pointer := store.Pointer{SHA256: strings.Repeat("a", 64), Size: 5}.Bytes()
	in.ReportAttachment = reportPictures(map[string][]byte{"dump.png": pointer, "notes.txt": []byte("a note\n"), "../x.png": pngBytes()})
	// a finding's file is no picture of the report sections
	in.Attachment = func(*finding.Finding, string) ([]byte, bool) {
		t.Error("a finding's file is read for a report section")
		return pngBytes(), true
	}
	for what, src := range map[string]string{
		"missing": "attachments/none.png", "pointer": "attachments/dump.png", "remote": "https://x.test/a.png",
		"parent": "attachments/../x.png", "no picture": "attachments/notes.txt", "other folder": "/etc/hostname",
	} {
		in.Report = []ReportText{{Name: "Scope", Body: "![alt](" + src + ")"}}
		if x := XHTML(in, false); !strings.Contains(x, "<em>[image removed: alt]</em>") || strings.Contains(x, "<img") {
			t.Errorf("%s:\n%s", what, x)
		}
	}
}

// A finding can have the ID "report": its pictures and the report's are
// different files.
func TestHTMLZipReportPicture(t *testing.T) {
	a, b := pictureOf(t, 4, 4), pictureOf(t, 6, 6)
	in := input(t)
	in.Findings = []*finding.Finding{mk(t, "report", "XSS", "high", "complete", map[string]string{"Impact": "![theirs](attachments/shot.png)"})}
	in.Report = []ReportText{{Name: "Scope", Body: "![ours](attachments/shot.png)"}}
	in.Attachment = func(*finding.Finding, string) ([]byte, bool) { return a, true }
	in.ReportAttachment = reportPictures(map[string][]byte{"shot.png": b})
	res, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	files := unzip(t, res.Data)
	page := files["acme/index.html"]
	for name, want := range map[string]struct {
		data []byte
		alt  string
	}{"report-shot.png": {a, "theirs"}, "report~shot.png": {b, "ours"}} {
		if files["acme/images/"+name] != string(want.data) {
			t.Errorf("%s is not its own picture; files %v", name, keys(files))
		}
		if strings.Count(page, `<img src="images/`+name+`" alt="`+want.alt+`" />`) != 1 {
			t.Errorf("%s is not shown once:\n%s", name, page)
		}
	}
	if len(files) != 3 {
		t.Errorf("files %v", keys(files))
	}
}

// The report in the Full ZIP is made while the engagement's lock is held: its
// pictures are read without it.
func TestFullZipReportPicture(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	in := input(t)
	st := store.New(r, in.Cfg, nil)
	alice := gitrepo.Author{Name: "alice", Email: "alice@yars.local"}
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, alice); err != nil {
		t.Fatal(err)
	}
	pic := pictureOf(t, 5, 5)
	name, err := st.AddReportAttachment("acme", "shot.png", pic, alice)
	if err != nil {
		t.Fatal(err)
	}
	in.Report = []ReportText{{Name: "Scope", Body: "![shot](attachments/" + name + ")"}}
	in.ReportAttachment = func(rel string) ([]byte, bool) {
		if as, err := st.ReportAttachments("acme"); err != nil || len(as) != 1 {
			t.Errorf("listed under the lock: %+v %v", as, err)
		}
		b, err := st.ReadReportAttachment("acme", rel)
		return b, err == nil
	}
	var buf bytes.Buffer
	done := make(chan error, 1)
	go func() {
		_, err := FullZip(&buf, in, filepath.Join(r.Dir, "engagements", "acme"), func() (func(), error) { return st.LockEngagement("acme"), nil }, nil, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the Full ZIP waits for its own lock")
	}
	files := unzip(t, buf.Bytes())
	if files["acme/report/attachments/shot.png"] != string(pic) || !strings.Contains(files["acme/report.html"], dataURI(pic)) {
		t.Fatalf("files %v", keys(files))
	}
}

func TestConfluenceReportPicture(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{}}
	r, e := confSetup(t, c)
	in := input(t)
	in.Report = []ReportText{{Name: "Scope", Body: "![shot](attachments/shot.png)"}}
	in.ReportAttachment = reportPictures(map[string][]byte{"shot.png": pngBytes()})
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if a := c.pages["1"].Attachments["report~shot.png"]; a == nil || !bytes.Equal(a.Data, pngBytes()) || a.Type != "image/png" {
		t.Fatalf("attachments %v", c.pages["1"].Attachments)
	}
	if body := c.writes[len(c.writes)-1]; !strings.Contains(body, `<ac:image ac:alt="shot"><ri:attachment ri:filename="report~shot.png" /></ac:image>`) {
		t.Fatalf("body:\n%s", body)
	}
	// the page of one finding has no report sections
	in.Findings = in.Findings[:1]
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if p := c.pages["2"]; p == nil || len(p.Attachments) != 0 {
		t.Fatalf("the page of one finding: %+v", p)
	}
}

// A script's JSON has no place for the bytes: its sections go without.
func TestScriptReportPicture(t *testing.T) {
	if _, err := exec.LookPath("cat"); err != nil {
		t.Skip("no cat")
	}
	r, dir := runner(t, "")
	writeFile(t, dir, "s.sh", "#!/bin/sh\ncat\n", 0o755)
	in := input(t)
	in.Report = []ReportText{{Name: "Scope", Body: "![shot](attachments/shot.png)"}}
	in.ReportAttachment = func(string) ([]byte, bool) {
		t.Error("a picture is read for a script")
		return nil, false
	}
	res, err := r.Run(context.Background(), Exporter{ID: "s", Type: "script", Script: "s.sh", Extension: "json"}, in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Data), `[image removed: shot]`) {
		t.Fatalf("got %s", res.Data)
	}
}

// The PDF and Word get the picture as a file of its own, once.
func TestReportPictureForPandoc(t *testing.T) {
	in := input(t)
	in.Report = []ReportText{{Name: "Executive summary", Body: "![good](attachments/good.png)\n\n![broken](attachments/broken.png)"}}
	in.ReportAttachment = reportPictures(map[string][]byte{"good.png": pictureOf(t, 40, 20), "broken.png": pngBytes()})
	pics := &pictures{dir: t.TempDir()}
	in.strictImages, in.word, in.imageSrc = true, true, pics.add
	x := Report(in)
	if !strings.Contains(x, `<img src="picture-1.png" alt="good" `) || !strings.Contains(x, "[image removed: broken]") || pics.n != 1 || pics.err != nil {
		t.Fatalf("%d files, %v:\n%s", pics.n, pics.err, x)
	}
}
