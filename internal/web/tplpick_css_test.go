package web

import "testing"

// The Pick column of the template table holds its 18px radio between the
// 16px cell paddings, so the radio is never cut to an ellipsis.
func TestTemplatePickColumnFitsRadio(t *testing.T) {
	styleSheet(t).want(t, ".tpltable th.c-pick", "width: 56px")
}
