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
