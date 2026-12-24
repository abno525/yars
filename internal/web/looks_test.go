package web

import (
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/index"
)

// A panel's title and the first column of its table start at one edge, and the
// last column ends where the head's buttons do.
func TestPanelTableEdges(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".panel .table tr > :first-child", "padding-left: 24px")
	css.want(t, ".panel .table tr > :last-child", "padding-right: 24px")
	css.want(t, ".panel.compact :is(.table, .kv) tr > :first-child", "padding-left: 20px")
	css.want(t, ".panel.compact :is(.table, .kv) tr > :last-child", "padding-right: 20px")
	// a column of buttons is as wide as its button and the cell's paddings
	css.want(t, ".table th.c-act", "width: 136px") // 16 + 96 + 24
	css.want(t, ".dltable th.c-act2", "width: 152px")
	css.want(t, ".usertable th.c-acts", "width: 392px") // 16 + 3 of 112 + 2 gaps of 8 + 24
}

// Edit moves no column: the view has the editor's padding, and the place of its
// Remove column at the end.
func TestColumnsStayInTheEditor(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".atable th", "padding: 0 8px")
	css.want(t, ".atable td", "padding: 0 8px")
	css.want(t, ".atable th.c-x", "width: 64px")
	css.want(t, ".atable th.c-note", "width: 280px")
	css.want(t, ".atable:not(.aedit) th.c-note:last-child", "width: 344px")
	css.want(t, ".atable.rt:not(.aedit) th.c-result", "width: 216px")
	// Details: the label's column alone is fixed, and as wide as the editor's
	css.want(t, ".kv.details th:first-child", "width: 216px")
}

// The reviewers keep a readable name in a narrow window: the empty place of the
// check's flag gives way first.
func TestReviewerChipStaysReadable(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".wfrevs:has(.rev)", "min-width: 208px")
	css.want(t, ".checkslot:not(:has(*))", "flex: 0 1 164px", "min-width: 0")
	css.want(t, ".wfcheck", "flex: 0 100 auto")
}

// The buttons of one row have one width.
func TestButtonsOfARowAlike(t *testing.T) {
	for _, layout := range []map[string][]wfSlotSpec{wfLayout, wfSimpleLayout} {
		for status, row := range layout {
			for _, s := range row {
				if s.width != "w120" {
					t.Errorf("%s: %s is %s", status, s.act, s.width)
				}
			}
		}
	}
	tplHas(t, "delete_engagement.html", `<a class="btn secondary w128" href="/e/{{.Eng.ID}}"`, `<button class="btn danger w128">Delete</button>`)
	tplHas(t, "purge.html", `<a class="btn secondary w128" href="{{$m.Back}}">Cancel</a>`, `<button class="btn danger w128">Purge</button>`)
	tplHas(t, "login_code.html", `<a class="btn secondary w152" href="/login">Cancel</a>`)
	tplHas(t, "two_factor_first.html", `<button class="btn secondary w152" form="logout">Log out</button>`)
	tplHas(t, "export_preview.html", `<a class="btn secondary w160"`)
	for _, name := range []string{"assets.html", "refs.html", "eng_overview.html", "eng_report.html"} {
		if s := templateText(t, name); strings.Contains(s, `w112" name="op" value="add"`) || !strings.Contains(s, `w96" name="op" value="add"`) {
			t.Errorf("%s: Add row is not as wide as Edit, whose place it takes", name)
		}
	}
}

// New finding: the template list does not jump while the title is typed. The
// place is that of the three rows it shows at most.
func TestNewFindingKeepsThreeDuplicates(t *testing.T) {
	ms := make([]index.Match, 5)
	if v := dupsOf("acme", ms[:min(len(ms), dupsShown)], ""); len(v.Rows) != 3 {
		t.Fatalf("%d rows", len(v.Rows))
	}
	css := styleSheet(t)
	css.want(t, ".newf .dups .dscroll", "min-height: 188px")
	if css.px(t, ".table th", "height")+3*css.px(t, ".dtable td", "height") != 188 {
		t.Error("188 px is not the head and three rows")
	}
	e := setup(t)
	for range 5 {
		if _, err := e.srv.Store.CreateFinding("acme", "Outdated TLS configuration", e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
	}
	b := e.do(t, "alice", "GET", "/e/acme/findings/new/dups?title=Outdated+TLS+configuration", nil, nil).Body.String()
	if n := strings.Count(b, `<td class="fid">`); n != 3 {
		t.Errorf("%d rows:\n%s", n, b)
	}
}

// New engagement has the page's width, and a place for every field's message.
func TestNewEngagementForm(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/engagements/new", nil, nil).Body.String()
	wantAll(t, "the form", b, `<div class="nefields">`, `id="id-err"></span>`, `id="name-err"></span>`, `id="start-err"></span>`, `id="end-err"></span>`)
	b = e.do(t, "dora", "POST", "/engagements/new", url.Values{"id": {""}, "name": {""}}, nil).Body.String()
	wantAll(t, "without an ID and a name", b, `id="id-err">Required</span>`, `id="name-err">Required</span>`)
	css := styleSheet(t)
	css.want(t, ".nefields", "grid-template-columns: repeat(5, minmax(0, 1fr))")
	css.want(t, ".neteamlist", "display: grid")
}

// Text on the dark theme's lighter green and red is dark, as it is on a signed
// off finding's.
func TestTagContrast(t *testing.T) {
	css := styleSheet(t)
	for _, sel := range []string{".tag.result-fixed", ".tag.good", ".tag.result-not_fixed", ".tag.status-ok", ".tag.bad", ".tag.dl-ok", ".tag.dl-failed", ".tag.nev-returned", ".tag.nev-approved"} {
		css.want(t, sel, "color: var(--bg)")
	}
	css.want(t, ".tag.nev-signed_off", "background: var(--signed-off)", "color: var(--on-pale)")
	css.want(t, ".tag.lead-open", "color: var(--run-text)")
	css.want(t, ".ln .lno", "color: var(--muted)")
}

// Info has one colour, which is not the empty bar's; findings without a
// severity have a row of their own in the Report's totals.
func TestSeverityInfoAndNone(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".seg-info", "fill: var(--sev-info)", "background: var(--sev-info)")
	css.want(t, ".seg-none", "fill: var(--bar-draft)", "background: var(--bar-draft)")
	e := setup(t)
	if _, err := e.srv.Store.CreateFinding("acme", "Unscored", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	p := between(e.do(t, "alice", "GET", "/e/acme/report", nil, nil).Body.String(), "<h2>Severity totals</h2>", "</section>")
	wantAll(t, "the totals", p, `<span class="tag nodef">Not Defined</span>`, `<rect class="seg-none"`)
	p = between(e.do(t, "alice", "GET", "/e/acme/overview", nil, nil).Body.String(), `<div class="tiles sevtiles">`, "</section>")
	wantAll(t, "the tiles", p, `<span class="tl">Not Defined</span>`)
}

// Contents longer than the window scrolls with the page until its end is seen.
func TestContentsEndCanBeRead(t *testing.T) {
	styleSheet(t).want(t, ".toc", "position: sticky", "top: var(--toc-top, 88px)")
	wantAll(t, "app.js", setup(t).do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String(), "'--toc-top'")
}

// The longest words fit their boxes: "Partially fixed" its tag, "Confirmed · 12"
// a board filter in a window of 1296, and a header stands over its column.
func TestWordsFitTheirBoxes(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".tag", "width: 120px", "padding: 0 2px")
	css.want(t, ".tbsearch", "min-width: 112px")
	css.wantIn(t, "@media (width < 1440px)", ".seg.tbseg > a", "padding: 0", "font-size: 12px")
	css.want(t, ".sevchart th.c-num", "width: 112px")
	css.want(t, ".ordert th.c-omv", "padding-left: 4px") // the buttons' margin
}

// Spaces that were there twice,and a panel that was always empty.
func TestNoStrayGaps(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".panel .md pre", "margin: 16px 0")
	css.want(t, ".exportpage", "gap: 16px")
	css.want(t, ".seg.tbseg > a", "padding: 0 4px")
	tplHas(t, "cvss.html", `<label class="flush">Severity`)
	tplHas(t, "export.html", `<div class="errslot">`)
	if s := templateText(t, "token_new.html"); strings.Contains(s, "<h2>Token</h2>") {
		t.Error("New token has the panel of a token that never comes")
	}
}
