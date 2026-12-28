package web

import (
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// A panel's title is never what gives way in its head: "Rule pack" stood on
// two lines beside a message slot that kept its 320 px with nothing in it. A
// title that holds a vector or a file's name is cut in itself. The widths on
// the screen are checked in a browser.
func TestPanelTitlesStayOnOneLine(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".panelhead > h2", "flex: none")
	css.want(t, ".panelhead .actions", "flex: 0 1 auto", "min-width: 0")
	css.want(t, ".panelhead .pstate", "width: 320px", "flex: 0 1 auto")
	for _, sel := range []string{".panel.cvss .panelhead > h2", ".result .panelhead h2", ".redact .panelhead h2"} {
		css.want(t, sel, "flex: 0 1 auto", "min-width: 0")
	}
	// the refused retest result still takes the whole rest of its head
	css.after(t, "", ".resultp .panelhead .pstate", ".panelhead .pstate")
}

// The reasons' table of the CVSS editor has two columns: the reason takes what
// the metric's name leaves, not a width of its own that split the rest.
func TestCVSSReasonTakesTheRest(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".reasons th:first-child", "width: 200px")
	css.none(t, ".reasons th:nth-child(2)")
}

// In a low window the team board keeps a height its forms fit in, and the page
// scrolls: the message box of a new lead was one line high.
func TestTeamBoardKeepsRoomForItsForms(t *testing.T) {
	css := styleSheet(t)
	least := css.px(t, ".tboard", "min-height")
	if got := css.px(t, ".tbthread", "min-height"); got != least {
		t.Errorf("the thread keeps %g px, the board %g px", got, least)
	}
	// 508 px were left at 800 px, with 24 for the message
	if room := 24 + least - (800 - css.calcLess(t, ".tboard", "--tb-h")); room < 96 {
		t.Errorf("%g px for the message of a new lead", room)
	}
}

// The line on what changed has two lines in the Issued table, and the columns
// beside it no more than they need.
func TestIssuedChangeHasRoom(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".issuedtable .chg", "display: -webkit-box", "-webkit-box-orient: vertical", "-webkit-line-clamp: 2", "white-space: normal", "overflow: hidden")
	css.want(t, ".issuedtable th.c-who", "width: 120px")
	// 16, Download, 8, Remove and the panel's 20
	css.want(t, ".issuedtable th.c-acts", "width: 252px")
	css.after(t, "", ".issuedtable th.c-who", ".table th.c-who")
	css.after(t, "", ".issuedtable th.c-acts", ".table th.c-acts")
	tplHas(t, "export.html", `<td title="{{.Change}}"><span class="chg">{{.Change}}</span></td>`)
}

// Withdraw and Return are red while their reason is open. Red is light in the
// dark theme: the text on it is the page's colour, as on the red tags.
func TestOpenDangerButtonReadsInTheDark(t *testing.T) {
	styleSheet(t).want(t, ".btn.danger[aria-expanded=true]", "background: var(--red)", "color: var(--bg)")
}

// One mark for a refused field, wherever it stands: a red border and a line
// inside it, so nothing moves.
func TestOneMarkForARefusedField(t *testing.T) {
	css := styleSheet(t)
	const form = ":is(.reasons, .paste, .nefield, .rf, .tbcomposer, .tbfields) :is(input, textarea)[aria-invalid=true]"
	css.exactly(t, form, "border: 1px solid var(--red)", "box-shadow: inset 0 0 0 1px var(--red)")
	if all := css.selectorsWith("[aria-invalid=true]"); len(all) != 1 {
		t.Errorf("a mark of its own: %q", all)
	}
	// after what sets the border of the field itself
	css.after(t, "", form, ".regex input.monoin")
}

// The colour of a button that is off is too faint for a word that is read: the
// severity and score of a withdrawn finding, "optional" in the MCP guide.
func TestReadWordsAreNotAsFaintAsButtonsThatAreOff(t *testing.T) {
	css := styleSheet(t)
	for _, sel := range []string{".titlecol:has(.withdrawn-title) .sevpill .tag", ".prow .op"} {
		css.want(t, sel, "color: var(--muted)")
	}
}

// A bulk reason looks as every other field does: the focus alone is orange.
func TestBulkReasonHasAPlainBorder(t *testing.T) {
	css := styleSheet(t)
	css.lacks(t, ".bdlg textarea", "border")
	css.none(t, ".wtypes ~ label textarea:not(:focus)")
}

// A field that cannot be changed looks the same in every form.
func TestReadOnlyFieldsLookAlike(t *testing.T) {
	styleSheet(t).want(t, ":is(.sitem, .rf) input[readonly]", "background: var(--panel)", "color: var(--muted)")
}

// A placeholder is the muted text in both themes: the browser's own grey does
// not have the contrast in the dark one.
func TestPlaceholderIsMuted(t *testing.T) {
	styleSheet(t).want(t, "::placeholder", "color: var(--muted)", "opacity: 1")
}

// The number of a finding in the line above a title is a chip, as heavy as the
// others, also where it is a link.
func TestCrumbChipIsNotBold(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".crumbs a.idchip", "font-weight: 500")
	css.after(t, "", ".crumbs a.idchip", ".crumbs a")
}

// "Verification · 19" is wider than its segment in a window under 1440: the
// text gets smaller there, as on the team board.
func TestStatusSegmentsFitUnder1440(t *testing.T) {
	css := styleSheet(t)
	const at = "@media (width < 1440px)"
	css.wantIn(t, at, ".seg.fseg > a", "padding: 0", "font-size: 12px")
	css.after(t, at, ".seg.fseg > a", ".seg > a")
}

// The settings under the log have the frame of the tables beside them.
func TestSystemSettingsTableHasAFrame(t *testing.T) {
	css := styleSheet(t)
	const sel = ".pbody > .settingtable"
	css.want(t, sel, "margin-top: 0", "border: 1px solid var(--line)")
	css.after(t, "", sel, ".settingtable", ".ruletable")
}

// What the job says has the most of the Destination head.
func TestJobSlotHasRoom(t *testing.T) {
	styleSheet(t).want(t, ".jobslot", "width: 880px", "flex: 0 1 auto", "min-width: 0")
}

// The two buttons that end a form have one width, and Cancel one look.
func TestCancelLooksLikeCancel(t *testing.T) {
	tplHas(t, "partials.html", ` w112" name="action" value="{{if simple}}reopen{{else}}return{{end}}" data-bulk-go`,
		`<button class="btn danger w112" name="action" value="withdraw" data-bulk-go`)
	if n := strings.Count(templateText(t, "partials.html"), `<button type="button" class="btn secondary w112" data-bulk-cancel>Cancel</button>`); n != 2 {
		t.Errorf("%d bulk forms end in a Cancel as wide as its neighbour", n)
	}
	tplHas(t, "assets.html", `<button type="button" class="btn secondary sm w96" data-redact-cancel>Cancel</button>`,
		`<button type="button" class="btn save sm w96" data-redact-save>Save</button>`)
	tplHas(t, "checks.html", `<button type="button" class="btn secondary w96" hx-post="{{.CancelURL}}"`,
		`<button type="button" class="btn secondary sm w120" data-dismiss-cancel="dismiss-{{.N}}">Cancel</button><button class="btn save sm w120"`)
	tplHas(t, "chat.html", `<button type="button" class="btn secondary sm w80" data-msg-edit="{{.ID}}">Cancel</button>`)
}

// A value that is not there is "—" on every page.
func TestNoValueIsADash(t *testing.T) {
	if b := templateText(t, "partials.html"); strings.Contains(b, "Empty</p>") || strings.Count(b, `<p class="muted">—</p>`) != 3 {
		t.Error("a section without text says something else")
	}
	e := setup(t)
	e.toComplete(t)
	if b := e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String(); !strings.Contains(b, `<td><span class="trackslot">—</span></td>`) {
		t.Errorf("a finding without an issue:\n%s", between(b, "<tbody>", "</tbody>"))
	}
}

// A retest whose result nobody can set any more shows "—" for it, not a panel
// with nothing in it that asks for one.
func TestLockedRetestWithoutResult(t *testing.T) {
	e := setup(t)
	e.retestOfTest(t, "rt")
	panel := func(user string) string {
		b := e.do(t, user, "GET", "/e/rt/f/"+fdir, nil, nil).Body.String()
		return between(b, `<section class="panel resultp`, "</section>")
	}
	const none, asks = `<p class="muted">—</p>`, `<span class="req">Needs result</span>`
	if p := panel("dora"); strings.Contains(p, none) || !strings.Contains(p, asks) {
		t.Errorf("open:\n%s", p)
	}
	if err := e.srv.Store.Archive("rt", wDora); err != nil {
		t.Fatal(err)
	}
	if p := panel("dora"); !strings.Contains(p, none) || strings.Contains(p, asks) || strings.Contains(p, " needs") {
		t.Errorf("archived:\n%s", p)
	}
}

// With nothing to retest there is no retest to create.
func TestNewRetestWithoutFindings(t *testing.T) {
	e := setup(t)
	const off = `<button class="btn primary w128" disabled>Create retest</button>`
	if b := e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String(); !strings.Contains(b, off) {
		t.Errorf("no finding: %s", between(b, `<div class="actions">`, "</div>"))
	}
	e.toComplete(t)
	if b := e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String(); strings.Contains(b, off) {
		t.Error("off with a finding to retest")
	}
}

// A page that moves nothing offers nothing to pick.
func TestMovePageOffPicksNothing(t *testing.T) {
	e := setup(t)
	e.newEng(t, "beta")
	e.toComplete(t)
	b := e.onMove(t)
	if r := targetRow(b, "beta"); !strings.Contains(r, " disabled") {
		t.Errorf("the target:\n%s", r)
	}
	if team := movePanel(b, "Team"); !strings.Contains(team, `name="team" value="1" checked disabled>`) {
		t.Errorf("the team:\n%s", team)
	}
}

// The webhook in the form under the table says so in its row, as an edited
// rule, brand and destination do.
func TestWebhookRowSaysEditing(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	for _, u := range []string{"https://hooks.example/one", "https://hooks.example/two"} {
		rec := e.do(t, "dora", "POST", "/admin/webhooks", url.Values{"url": {u}, "event": {"chat.posted"}, "all": {"1"}}, nil)
		if rec.Code != 303 {
			t.Fatalf("%s: %d %s", u, rec.Code, rec.Body)
		}
	}
	hooks, err := d.Webhooks()
	if err != nil || len(hooks) != 2 {
		t.Fatal(hooks, err)
	}
	const editing = `<span class="btn save sm w96" aria-current="true">Editing</span>`
	edit := func(h db.Webhook) string {
		return `<a class="btn ghost sm w96" href="/admin/webhooks?edit=` + itoa(h.ID)
	}
	b := e.do(t, "dora", "GET", "/admin/webhooks", nil, nil).Body.String()
	if strings.Contains(b, editing) || !strings.Contains(b, edit(hooks[0])) || !strings.Contains(b, edit(hooks[1])) {
		t.Errorf("nothing edited:\n%s", between(b, "<tbody>", "</tbody>"))
	}
	b = e.do(t, "dora", "GET", "/admin/webhooks?edit="+itoa(hooks[1].ID)+"&hook="+itoa(hooks[1].ID), nil, nil).Body.String()
	if strings.Count(b, editing) != 1 || !strings.Contains(b, edit(hooks[0])) || strings.Contains(b, edit(hooks[1])) {
		t.Errorf("the second edited:\n%s", between(b, "<tbody>", "</tbody>"))
	}
}
