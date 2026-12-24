package web

import (
	"strings"
	"testing"
)

// The retest result control is a segmented control like the others (40 px
// high, each option filling its segment, the dividers full height). Its form
// sits in the panel, so the panel's rule for the blocks of a panel's form
// (.panel > form > :not(.flush), 16 px 24 px) also reached its labels, which
// are the segments: they opt out with flush.
func TestRetestResultSegmentsHaveNoPanelMargin(t *testing.T) {
	e := setup(t)
	e.retestOfTest(t, "rt")
	b := e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String()
	form := between(b, `<form class="seg fill n5 result-seg"`, "</form>")
	if n := strings.Count(form, "<label"); n != 5 || strings.Count(form, `<label class="flush">`) != n {
		t.Fatalf("the result segments are not flush:\n%s", form)
	}
	css := styleSheet(t)
	// five equal segments fill the panel between its margins: the form has
	// them, so a width of 100 % would run over the edge
	css.want(t, ".seg.fill.n5", "grid-template-columns: repeat(5, minmax(0, 1fr))")
	css.want(t, ".seg.fill", "display: grid", "width: 100%")
	css.want(t, ".seg.result-seg", "width: auto")
	css.after(t, "", ".seg.result-seg", ".seg.fill")
	// the panel's margin leaves .flush out
	css.want(t, ".panel > form > :not(.panelhead):not(table):not(input[type=hidden]):not(.flush)", "margin: 16px 24px")
	// nothing moves when a result is chosen or refused: the red edge of a
	// panel that needs one does not change its border's width (the error's
	// slot is in the panel's head)
	css.lacks(t, ".panel.resultp.needs", "border", "border-width")
}
