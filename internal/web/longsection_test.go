package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
)

// tooLong is what a page says of a section over finding.MaxBody.
const tooLong = "a section can have at most 128 KB of text"

// longText is a text over finding.MaxBody, with Markdown in its last line.
var longText = strings.Repeat("GET /search?q=1 HTTP/1.1\n", finding.MaxBody/25+1) + "\n**the end** <b>"

// longByHand writes longText into section Impact of the test finding, as a
// file from before the limit has it.
func (e *env) longByHand(t *testing.T) {
	t.Helper()
	er, err := e.srv.Store.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	name := "findings/" + fdir + "/finding.md"
	p := filepath.Join(er.Dir, filepath.FromSlash(name))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := finding.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	f.SetSection("Impact", longText)
	if err := os.WriteFile(p, f.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := er.Commit([]string{name}, "by hand", gitrepo.Author{Name: "x", Email: "x@x"}); err != nil {
		t.Fatal(err)
	}
	e.srv.Store.Invalidate("acme")
}

// The Save of a section that is too long writes nothing and answers the
// editor with the text still in it, of a finding, the report and a template.
func TestLongSectionKeepsTheText(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "HSTS")
	before := e.commits(t)
	for _, path := range []string{fshort + "/s/Impact", "/e/acme/report/s/Scope", "/templates/hsts/s/Description"} {
		rec := e.do(t, "alice", "POST", path, url.Values{"body": {longText}}, hxReq)
		b := rec.Body.String()
		if rec.Code != http.StatusBadRequest || !strings.Contains(b, `<p class="error editerr">invalid section body: `+tooLong+`</p>`) {
			t.Errorf("%s: %d %.300s", path, rec.Code, b)
		}
		if got := editorForm(b).Get("body"); got != longText {
			t.Errorf("%s: %d bytes of the text are in the editor, want %d", path, len(got), len(longText))
		}
	}
	if e.commits(t) != before {
		t.Error("a refused Save made a commit")
	}
}

// The previews render what a Save takes, and tell of a longer text instead.
func TestPreviewLongSection(t *testing.T) {
	e := setup(t)
	fits := longText[len(longText)-finding.MaxBody:]
	for _, path := range []string{"/e/acme/preview?f=" + fdir + "&s=Impact", "/e/acme/preview?report=1", "/preview"} {
		if rec := e.do(t, "alice", "POST", path, url.Values{"body": {fits}}, hxReq); rec.Code != 200 || !strings.Contains(rec.Body.String(), "<strong>the end</strong>") {
			t.Errorf("%s, a text that fits: %d", path, rec.Code)
		}
		if rec := e.do(t, "alice", "POST", path, url.Values{"body": {longText}}, hxReq); rec.Code != 200 || rec.Body.String() != `<p class="error">`+tooLong+`</p>` {
			t.Errorf("%s: %d %.300s", path, rec.Code, rec.Body.String())
		}
	}
}

// A section that is longer already is shown as it was typed, is in the report
// as any other, and holds up no other editor: also with Save all, where its
// own is open and left as it was.
func TestStoredLongSection(t *testing.T) {
	e := setupSerial(t)
	e.longByHand(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	b := e.do(t, "alice", "GET", fshort, nil, nil).Body.String()
	shown := between(b, `id="s-impact"`, "</section>")
	if want := "\n\n**the end** &lt;b&gt;</code></pre>"; !strings.Contains(shown, `<div class="md"><pre><code>GET /search?q=1`) || !strings.Contains(shown, want) {
		t.Errorf("the page has %d bytes of the section, the last ones %q", len(shown), shown[max(0, len(shown)-80):])
	}
	b = e.do(t, "dora", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
	if !strings.Contains(b, "<strong>the end</strong>") {
		t.Error("the report does not have the section")
	}
	long, title, fix := e.opened(t, "dora", "/s/Impact/edit"), e.opened(t, "dora", "/title/edit"), e.opened(t, "dora", "/s/Remediation/edit")
	long.Set("body", strings.ReplaceAll(long.Get("body"), "\n", "\r\n")) // as a browser sends it
	title.Set("title", "New title")
	fix.Set("body", "Bind the values.")
	rec := e.do(t, "dora", "POST", saveAll, allForm(sent{"title", title}, sent{"s/Impact", long}, sent{"s/Remediation", fix}), hxReq)
	if rec.Code != 200 {
		t.Fatalf("Save all: %d %.300s", rec.Code, rec.Body.String())
	}
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	impact, _ := ref.F.Section("Impact")
	if rem, _ := ref.F.Section("Remediation"); ref.F.Meta.Title != "New title" || strings.TrimSpace(rem) != "Bind the values." || strings.Trim(impact, "\n") != longText {
		t.Errorf("title %q, remediation %.40q, impact %d bytes", ref.F.Meta.Title, rem, len(impact))
	}
}
