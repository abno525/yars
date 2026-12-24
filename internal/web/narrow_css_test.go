package web

import (
	"fmt"
	"strings"
	"testing"
)

// Beside the 560px chat the CVSS panel and the assets table are 567px and
// 615px wide in a window of 1280. A row of the calculator goes on two lines
// as soon as its name, four buttons and flag do not fit on one, and the
// assets' Host and Note give way to URL. The widths on the screen are
// checked in a browser.
func TestCVSSAndAssetsFitBesideTheChat(t *testing.T) {
	css := styleSheet(t)
	columns := css.value(t, ".mrow", "grid-template-columns")
	row := pxsOf(columns)
	if len(row) != 4 {
		t.Fatalf("a row of the calculator has the columns %q", columns)
	}
	// the buttons' column has its least width there, and takes the rest
	css.want(t, ".mrow", fmt.Sprintf("grid-template-columns: minmax(%gpx, %gpx) minmax(%gpx, 1fr) %gpx", row[0], row[1], row[2], row[3]))
	name, track, flag := row[0], row[2], row[3]
	if seg := css.px(t, ".seg.cvss-seg > label > span", "--seg-w"); track < 4*seg+2 {
		t.Errorf("four buttons of %gpx in %gpx", seg, track)
	}
	if ns := css.px(t, ".ns", "width"); flag != ns {
		t.Errorf("the flag is %gpx wide, its column %gpx", ns, flag)
	}
	narrow, at := css.under(t, ".mrow", "@container")
	if want := name + track + flag + 2*css.px(t, ".mrow", "gap"); at != want {
		t.Errorf("a row takes two lines below %gpx, one line needs %gpx", at, want)
	}

	width := func(col string) float64 {
		t.Helper()
		return css.px(t, ".atable th."+col, "width")
	}
	port, x := width("c-port"), width("c-x")
	table, limit := css.under(t, ".atable th.c-host", "@container")
	if fixed := width("c-host") + port + width("c-note") + x; limit < fixed {
		t.Errorf("the assets keep their widths down to %gpx, the fixed columns take %gpx", limit, fixed)
	}
	shares := css.pctIn(t, table, ".atable th.c-host", "width") + css.pctIn(t, table, ".atable th.c-note", "width")
	if url := 615 - 615*shares/100 - port - x; url < 120 {
		t.Errorf("URL gets %gpx of 615px", url)
	}

	afterWide(t, css, narrow, ".mrow")
	afterWide(t, css, table, ".atable th.c-host", ".atable th.c-note")
	css.want(t, ".metrics", "padding: 4px 24px 8px", "container-type: inline-size")
	css.want(t, "#assets", "container-type: inline-size")
	css.want(t, ".cvss-seg", "justify-self: start", "max-width: 100%")
	css.want(t, ".cvss-seg > label", "min-width: 0")
	// the name and the flag on the first line, the buttons over the whole second one
	css.wantIn(t, narrow, ".mrow", "padding: 8px 0", "grid-template-columns: minmax(0, 1fr) 88px", "gap: 6px 16px")
	css.wantIn(t, narrow, ".mrow > :nth-child(2)", "grid-row: 2", "grid-column: 1 / -1")
}

// The attachments beside the chat: the fixed columns take 416px of a panel that
// is 376px wide in the narrowest window (1024), which left the name nothing.
// They get narrower, the type goes last (the name ends in it), and a long name
// takes two lines. The widths on the screen are checked in a browser.
func TestAttachmentsFitBesideTheChat(t *testing.T) {
	css := styleSheet(t)
	narrow, at := css.under(t, ".atttable th.c-kind", "@container")
	least, last := css.under(t, ".atttable th:nth-child(2)", "@container")
	kind, size, act := css.pxIn(t, narrow, ".atttable th.c-kind", "width"), css.pxIn(t, narrow, ".atttable th.c-size", "width"), css.pxIn(t, narrow, ".atttable th.c-act", "width")
	slot, pad := css.pxIn(t, narrow, ".atttable .acts .w96", "width"), css.pxIn(t, narrow, ".atttable td:not(:first-child)", "padding-left")
	if act < 2*slot+8+2*pad {
		t.Errorf("two buttons of %gpx in %gpx", slot, act)
	}
	if name := at - 416; name < 200 {
		t.Errorf("the columns keep their widths down to %gpx, where the name has %gpx", at, name)
	}
	if name := last - kind - size - act; name < 100 {
		t.Errorf("the type stays down to %gpx, where the name has %gpx", last, name)
	}
	if name := 374 - size - act; name < 100 {
		t.Errorf("the name has %gpx in the narrowest window", name)
	}
	css.wantIn(t, narrow, ".atttable .acts .btn", "padding: 0 4px")
	for _, sel := range []string{".atttable th:not(:first-child)", ".atttable td:not(:first-child)"} {
		if l := css.pxIn(t, narrow, sel, "padding-left"); l != pad {
			t.Errorf("%s has %gpx on its left, a cell %gpx", sel, l, pad)
		}
		css.pxIn(t, narrow, sel, "padding-right")
	}
	for _, sel := range []string{".atttable th:nth-child(2)", ".atttable td:nth-child(2)"} {
		css.wantIn(t, least, sel, "display: none")
	}

	css.want(t, ".atttable th.c-act", "width: 224px")
	afterWide(t, css, narrow, ".atttable th.c-kind", ".atttable th.c-size", ".atttable th.c-act")
	css.after(t, narrow, ".atttable td:not(:first-child)", ".atttable td.acts")
	if css.first(t, least, ".atttable th:nth-child(2)") < css.last(t, narrow, ".atttable th.c-kind") {
		t.Error("the narrowest panel's rule stands before the narrow one's")
	}
	css.want(t, "#attachments", "container-type: inline-size")
	css.wantIn(t, narrow, ".atttable .clip", "white-space: normal", "word-break: break-all", "display: -webkit-box", "-webkit-box-orient: vertical", "-webkit-line-clamp: 2")
}

// The top bar of a director has five tabs. In a window narrower than it, Search
// lay under the name and Admin under Go to. Its fixed parts get narrower, the
// tabs keep their room and the name gives way. The widths on the screen are
// checked in a browser.
func TestTopBarFitsTheNarrowestWindow(t *testing.T) {
	css := styleSheet(t)
	at := css.below(t, ".goto", "@media", 1248)
	css.wantIn(t, at, ".engpick", "width: 168px")
	css.wantIn(t, at, ".engpick select", "width: 168px")
	css.wantIn(t, at, ".nav", "flex: 1 0 auto")
	css.wantIn(t, at, ".nav a", "padding: 0 8px")
	css.wantIn(t, at, ".who", "flex: 0 1 auto", "min-width: 0")
	css.wantIn(t, at, ".goto", "width: 64px", "padding: 0", "justify-content: center")
	css.wantIn(t, at, ".goto kbd", "display: none")
	afterWide(t, css, at, ".engpick", ".engpick select", ".nav", ".nav a", ".who", ".goto", ".goto kbd")
}

// Beside the chat in a window of 1280 every message of the checks read
// "explain the no…", and in one of 1024 there was none. It has a line of its
// own, and its full text stays in the title. A row that is hidden stays so. The
// head's name is not squeezed out by its three slots. The widths on the screen
// are checked in a browser.
func TestChecksFitBesideTheChat(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".panel.checks", "container-type: inline-size")
	at := css.below(t, ".checks > .headacts .w96", "@container", 720)
	for _, sel := range []string{".checks > .headacts .w152", ".checks > details > .panelhead .w152", ".checks .checkstate"} {
		css.wantIn(t, at, sel, "width: 104px")
	}
	css.wantIn(t, at, ".checktable tr:not([hidden])", "display: grid", "grid-template-columns: 104px minmax(0, 2fr) minmax(0, 3fr) 96px")
	css.wantIn(t, at, ".checktable td:nth-child(2)", "grid-area: 2 / 1 / 3 / -1", "height: auto", "-webkit-line-clamp: 2", "white-space: normal")
	css.wantIn(t, at, ".checktable td[colspan]", "grid-column: 1 / -1")
	// it would show the hidden rows of Dismiss
	css.noneIn(t, at, ".checktable tr")
	afterWide(t, css, at, ".checktable td", ".checktable .dismissform")
	css.after(t, at, ".table.checktable tr > th[class]", ".table.checktable th.c-act")
	css.after(t, at, ".checks .checkstate", ".checkstate")
	css.after(t, at, ".checks > .headacts .w96", ".w96")

	at = css.below(t, ".steprow", "@container", 600)
	css.wantIn(t, at, ".checks > details > .panelhead", "height: 94px", "flex-wrap: wrap", "align-content: center", "gap: 8px")
	css.wantIn(t, at, ".steprow", "grid-template-columns: minmax(0, 1fr) 64px minmax(0, 1fr) 72px")
	afterWide(t, css, at, ".checks > details > .panelhead", ".checks > .headacts", ".steprow", ".stepstate.running progress")
}

// The reasons of the CVSS panel had no width left in the narrowest window: one
// letter a line. Their columns go by share there, and the eight metrics stand
// in two rows, so no value is cut.
func TestCVSSReasonsFitBesideTheChat(t *testing.T) {
	css := styleSheet(t)
	at := css.below(t, ".mgrid", "@container", 640)
	css.wantIn(t, at, ".mgrid", "grid-template-columns: repeat(4, minmax(0, 1fr))")
	css.wantIn(t, at, ".reasons-view tbody th", "white-space: normal")
	if share := css.pctIn(t, at, ".table.reasons-view th.c-metric", "width") + css.pctIn(t, at, ".table.reasons-view th.c-chosen", "width"); share > 65 {
		t.Errorf("Metric and Chosen take %g%%", share)
	}
	afterWide(t, css, at, ".mgrid", ".reasons-view tbody th", ".reasons-view td")
	css.after(t, at, ".table.reasons-view th.c-metric", ".reasons-view th.c-metric")
}

// A section's head gives its name and its buttons their room first; the slot
// for who else edits takes the rest of its 216px, the same whoever is in it.
// Before, the name was cut in a window of 1280 and the buttons lay under the
// chat in one of 1024. The widths on the screen are checked in a browser.
func TestSectionHeadFitsBesideTheChat(t *testing.T) {
	css := styleSheet(t)
	css.want(t, "section[id^=s-]", "container-type: inline-size")
	css.want(t, ".sechead .panel-tools", "flex: 1 0 auto", "justify-content: flex-end")
	css.want(t, ".sechead .slot.pres", "flex: 0 1 216px", "width: auto", "contain: inline-size")
	css.want(t, "#s-cvss", "white-space: nowrap")
	at := css.below(t, ".sechead", "@container", 560)
	twoLines := []string{"height: 96px", "flex-wrap: wrap", "align-content: center", "gap: 8px"}
	css.wantIn(t, at, ".sechead", twoLines...)
	css.wantIn(t, at, ".sechead > :first-child", "flex: 1 0 100%")
	// CVSS 3.1 went on two lines there, and Affected assets was cut
	for _, panel := range []string{"#cvss", "#assets", "#refs"} {
		css.wantIn(t, at, panel+" > .panelhead", twoLines...)
		css.wantIn(t, at, panel+" > .panelhead > *", "flex: 1 0 100%")
		css.wantIn(t, at, panel+" > .panelhead > .panel-tools", "justify-content: flex-end")
	}
	// of two rules as specific the later one counts
	css.after(t, "", ".sechead .panel-tools", ".panel-tools")
	css.after(t, at, ".sechead", ".panelhead")

	e := setup(t)
	for _, p := range []string{fpath, "/e/acme/f/" + fdir + "/s/Impact/edit"} {
		b := e.do(t, "alice", "GET", p, nil, nil).Body.String()
		if !strings.Contains(between(b, ` id="s-impact"`, "</h2>"), `<div class="panelhead sechead">`) {
			t.Errorf("%s: a section without the rules of its head", p)
		}
	}
}

// In the narrowest window (1024) the panel beside the chat is 376px wide, 326
// inside its border and padding. The calculator's head and footer are wider on
// one line: each takes two there, so All reasons is not under the chat and
// Clear vector not outside the window. The widths on the screen are checked in
// a browser.
func TestCVSSEditorFitsTheNarrowestWindow(t *testing.T) {
	css := styleSheet(t)
	narrow, at := css.under(t, ".panel.cvss.editing .panelhead", "@container")
	const padding, inside = 2 * 24, 326
	// the title (about 75), the score, the rating and All reasons; the vector gives way
	if head := padding + 75 + 3*128 + 4*12.0; at < head {
		t.Errorf("the head takes two lines below %gpx, one line needs %gpx", at, head)
	}
	// Clear vector, Restore, Cancel and Save
	if foot := padding + 128 + 3*96 + 4*8.0; at < foot {
		t.Errorf("the footer takes two lines below %gpx, one line needs %gpx", at, foot)
	}
	if line := 3*96 + 2*8; line > inside {
		t.Errorf("the footer's second line needs %dpx of %dpx", line, inside)
	}
	css.want(t, ".panel.cvss", "container-type: inline-size")
	css.wantIn(t, narrow, ".panel.cvss.editing .panelhead", "height: 104px", "display: grid", "grid-template-columns: repeat(3, minmax(0, 1fr))", "align-content: center", "gap: 12px")
	css.wantIn(t, narrow, ".scorehead", "display: contents")
	css.wantIn(t, narrow, ".scorehead .vector", "grid-column: 2 / -1")
	for _, sel := range []string{".scorehead .scorebox", ".scorehead .tag", ".scorehead .btn"} {
		css.wantIn(t, narrow, sel, "width: 100%", "padding: 0 4px")
	}
	css.wantIn(t, narrow, ".panel.cvss.editing .pfoot", "flex-wrap: wrap")
	css.wantIn(t, narrow, ".panel.cvss.editing .pstate", "flex-basis: calc(100% - 144px)")
	// the widths of one line
	css.want(t, ".panel.cvss.editing .panelhead", "height: 72px")
	css.want(t, ".scorehead", "display: flex")
	css.want(t, ".scorehead .scorebox", "width: 128px")
	css.want(t, ".scorehead .tag", "width: 128px")
	afterWide(t, css, narrow, ".panel.cvss.editing .panelhead", ".scorehead", ".scorehead .scorebox", ".scorehead .tag")
}
