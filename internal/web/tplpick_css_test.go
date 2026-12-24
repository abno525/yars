package web

import "testing"

// A Pick column holds its box of up to 20px between the panel's edge (24px)
// and the cell's padding, so the box is never cut to an ellipsis.
func TestTemplatePickColumnFitsRadio(t *testing.T) {
	styleSheet(t).want(t, ".table th.c-pick", "width: 60px")
}
