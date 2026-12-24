package web

import "testing"

// The checks tables (open and dismissed) leave the Message column at least
// 160px of the 632px table (1440x900): their fixed columns win over the
// shared .table widths and add up to at most 472px; Level holds the 120px
// level tag with the panel's 24px edge, Action the button with it.
func TestChecktableMessageWidth(t *testing.T) {
	css := styleSheet(t)
	width := func(col string) float64 {
		t.Helper()
		return css.px(t, ".table.checktable th."+col, "width")
	}
	open := width("c-level") + width("c-quote") + width("c-where") + width("c-act")
	dismissed := width("c-level") + width("c-reason") + width("c-where") + width("c-act")
	if open > 472 || dismissed > 472 {
		t.Fatalf("fixed columns %gpx (open) and %gpx (dismissed) of 632px", open, dismissed)
	}
	if width("c-level") < 24+120 {
		t.Fatal("the level tag (120px) does not fit")
	}
	if width("c-act") < 16+96+24 {
		t.Fatal("the Dismiss button (96px) and its padding do not fit")
	}
}
