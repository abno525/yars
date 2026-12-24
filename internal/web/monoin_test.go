package web

import "testing"

// A .monoin field (the new engagement's ID, a lead's host) is set in the
// mono font: the rule must outrank the base text-input rule
// (input:not([type=checkbox]):not([type=radio]), specificity 0,2,1).
func TestMonoInputOutranksBaseInput(t *testing.T) {
	css := styleSheet(t)
	for _, sel := range []string{".monoin", `input.monoin:not([type="checkbox"]):not([type="radio"])`} {
		css.want(t, sel, "font: 500 14px var(--mono)")
	}
}
