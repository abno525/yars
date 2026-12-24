package web

import (
	"math"
	"testing"
)

// The history page fits the window: only its list of changes scrolls. The
// list is the window less what stands above and below it: the top bar, main's
// top padding, the title (the crumbs, the gap and the heading's line), two
// gaps around the error slot, the panel's two borders and its head, and
// main's bottom padding. With 280 px the page scrolled 42 px at 1440 x 900.
func TestHistoryListFitsWindow(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", fpath+"/history", nil, nil).Body.String()
	wantClass(t, b, "section", "panel", "compact", "hevents")
	wantClass(t, b, "div", "evlist", "flush")
	wantClass(t, b, "div", "errslot")
	if t.Failed() {
		t.Fatalf("history page:\n%s", b)
	}
	css := styleSheet(t)
	above := css.px(t, ".topbar", "height") +
		css.box(t, "main", "padding")[0] +
		css.px(t, ".idchip", "height") +
		css.px(t, ".titlecol", "gap") +
		css.px(t, "h1", "font-size")*css.num(t, "h1", "line-height") +
		2*css.px(t, "main", "gap") +
		css.px(t, ".errslot", "height") +
		2*css.px(t, ".panel", "border") +
		css.px(t, ".panel.compact .panelhead", "height") +
		css.box(t, "main", "padding")[2]
	if less := css.calcLess(t, ".evlist", "max-height"); math.Ceil(above) != less {
		t.Errorf("%g px stand above and below the list, its max-height takes %g px off the window", above, less)
	}
	css.want(t, ".evlist", "display: flex", "flex-direction: column", "overflow-y: auto")
	// what the sum takes for granted: one column, the bar on top, no margins
	css.want(t, ".topbar", "position: sticky", "top: 0", "z-index: 10")
	css.want(t, "main", "max-width: 1760px", "margin: 0 auto", "display: flex", "flex-direction: column")
	css.want(t, "h1", "margin: 0", "font-weight: 700")
	css.want(t, ".titlecol", "display: flex", "flex-direction: column")
}
