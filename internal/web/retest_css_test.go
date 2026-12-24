package web

import "testing"

// The retest Original panel head never shrinks its label or status tag: the
// finding reference takes what is left and is cut with an ellipsis.
func TestRetestOriginalHeadKeepsLabel(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".orig .panelname h2", "flex: none")
	css.want(t, ".orig .panelname .tag", "flex: none")
	css.want(t, ".orig .panelname .mono", "flex: 0 1 auto", "min-width: 0", "font-size: 13px", "white-space: nowrap", "overflow: hidden", "text-overflow: ellipsis")
}
