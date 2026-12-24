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
// has a fixed width. The CVSS reasons and the report preview's pages do the
// same.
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
		"font-size: calc(10 * var(--pt)); line-height: 1.2; overflow-wrap: break-word;\n}",
		// chat and team board messages keep breaking anywhere
		".msg .md { overflow-wrap: anywhere; }",
		".tbmsg .md { overflow-wrap: anywhere;",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}

// The report preview's tables stay on the page: a word too long for its table
// may break anywhere, in the overview, the Details, the CVSS explanations and a
// table of the text. None scrolls.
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
	word := `<span class="rp-long">` + long + `</span>`
	for start, want := range map[string]string{
		`<table class="rp-overview">`: `<td class="num">9.8</td><td>` + word + "</td></tr>",
		`<table class="rp-details">`:  "<tr><th>Location</th><td>" + word + "</td></tr>",
		`<table class="rp-reasons">`:  "<td>" + word + "</td></tr>",
		"<table>\n":                   `<td><a href="` + long + `">` + word + "</a></td>",
	} {
		if x := between(b, start, "</table>"); !strings.Contains(x, want) {
			t.Errorf("the long word in %s does not break:\n%s", strings.TrimSpace(start), x)
		}
	}
	css := e.do(t, "dora", "GET", "/static/style.css", nil, nil).Body.String()
	for _, want := range []string{
		"\n.rp-long { overflow-wrap: anywhere; }\n",
		// a metric's name is on one line in the PDF, also the longest
		"\n.rp-body .rp-reasons td:not(:last-child) { white-space: nowrap; }\n",
		// the tests of the coverage are in the same columns, beside a long note too
		"\n.rp-body .rp-coverage { width: 100%; table-layout: fixed; overflow-wrap: anywhere; }\n",
		"\n.rp-body .rp-tiny { font-size: calc(5 * var(--pt)); }\n",
		// a picture has its size from its attributes, and is smaller in a column
		"\n.rp-body img { max-width: 100%; height: auto; vertical-align: bottom; }\n",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}

// A task list's boxes are the PDF's, also with blank lines between its points:
// the box stands in a paragraph of the point then.
func TestPreviewTaskList(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "- [x] done\n\n- [ ] open\n", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	e.toComplete(t)
	b := e.do(t, "dora", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
	if want := "<li>\n<p><input checked=\"\" disabled=\"\" type=\"checkbox\" /> done</p>"; !strings.Contains(b, want) {
		t.Fatalf("no %s in:\n%s", want, between(b, "<h2>Impact</h2>", "<h2>"))
	}
	css := e.do(t, "dora", "GET", "/static/style.css", nil, nil).Body.String()
	for _, want := range []string{
		"\n.rp-body li:has(> input, > p > input) { list-style-type: none; }\n",
		"\n.rp-body input { appearance: none; ", "\n.rp-body input:checked { background: ",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}
