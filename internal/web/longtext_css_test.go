package web

import (
	"strings"
	"testing"
)

// A long unbroken URL, token or hash in a section body or a Details value
// stays inside its panel (before: it ran past the panel's right edge and
// under the chat). A section body breaks such a word only where it would
// overflow, so Markdown table columns keep their word widths, and a table
// wider than the panel scrolls inside it; the Developers docs tables stay
// full-width tables. A Details value may break anywhere: its label column
// has a fixed width. The CVSS reasons, and the report preview's paper and
// its Field | Value tables, do the same.
func TestLongTextStaysInPanel(t *testing.T) {
	e := setup(t)
	long := "https://app.example.com/api/v1/" + strings.Repeat("a", 200)
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "See "+long+" now.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.UpdateDetails("acme", fdir, map[string]string{"Location": long}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	if sec := between(b, `id="s-impact"`, "</section>"); !strings.Contains(between(sec, `<div class="md">`, "</div>"), long) {
		t.Fatalf("the section body is not in .md:\n%s", sec)
	}
	if det := between(b, `id="details"`, "</section>"); !strings.Contains(det, `<td class="text">`+long+`</td>`) {
		t.Fatalf("the Details value is not in td.text:\n%s", det)
	}
	css := e.do(t, "dora", "GET", "/static/style.css", nil, nil).Body.String()
	for _, want := range []string{
		".md { overflow-wrap: break-word; }",
		".md table { display: block; width: max-content; max-width: 100%; overflow-x: auto; border-collapse: collapse; }",
		".doc table { display: table; width: 100%;",
		".kv td.text { white-space: pre-wrap; overflow-wrap: anywhere; }",
		".reasons-view td.text { overflow-wrap: anywhere; }",
		"font-size: 14px; line-height: 1.55; overflow-wrap: break-word;\n}",
		".sheet .rp-kv td, .sheet .rp-details td { overflow-wrap: anywhere; }",
		// chat and team board messages keep breaking anywhere
		".msg .md { overflow-wrap: anywhere; }",
		".tbmsg .md { overflow-wrap: anywhere;",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}

// The report preview's other tables stay on the paper too (before: a long
// Details value made the Findings overview, whose last column is the first
// Details row, as wide as the value, and a long CVSS explanation or a word in
// a Markdown table did the same to its table). The overview's Finding and
// Location cells and the explanation cell break anywhere; the ID, the score
// and the CVSS metric and value keep their words. A Markdown table scrolls
// inside the paper, as on the finding page.
func TestLongTextStaysOnPaper(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	long := "https://app.example.com/api/v1/" + strings.Repeat("a", 200)
	if err := st.UpdateSection("acme", fdir, "Impact", "| Field | Value |\n| --- | --- |\n| URL | "+long+" |\n", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateDetails("acme", fdir, map[string]string{"Location": long}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCVSS("acme", fdir, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", map[string]string{"AV": long, "C": "c", "I": "i", "A": "a"}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	e.toComplete(t)
	b := e.do(t, "dora", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
	sheet := between(b, `<article class="sheet">`, "</article>")
	ov := between(sheet, `<table class="rp-overview">`, "</table>")
	if !strings.Contains(ov, "<th>Location</th></tr>") || !strings.Contains(ov, `<td class="num">9.8</td><td>`+long+"</td></tr>") {
		t.Fatalf("the overview's last cell is not the Location:\n%s", ov)
	}
	if rs := between(sheet, `<table class="rp-reasons">`, "</table>"); !strings.Contains(rs, "<td>"+long+"</td></tr>") {
		t.Fatalf("the explanation is not the reasons' last cell:\n%s", rs)
	}
	if mt := between(sheet, "<table>\n", "</table>"); !strings.Contains(mt, `<td><a href="`+long+`">`+long+"</a></td>") {
		t.Fatalf("the Markdown table is not a table without a class on the paper:\n%s", sheet)
	}
	css := e.do(t, "dora", "GET", "/static/style.css", nil, nil).Body.String()
	for _, want := range []string{
		".sheet .rp-overview td:not(.fid):not(.num), .sheet .rp-reasons td:last-child { overflow-wrap: anywhere; }",
		".sheet table:not([class]) { display: block; width: max-content; max-width: 100%; overflow-x: auto; }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}
