package web

import (
	"slices"
	"strings"
	"testing"
)

// cssParts is what each shorthand sets. A name of the logical kind
// (block-size, padding-inline) is the side it is on a page written from left
// to right and from top to bottom. A property that is not here sets itself
// alone.
var cssParts = func() map[string][]string {
	m := map[string][]string{
		"animation":       {"animation-name", "animation-duration", "animation-timing-function", "animation-delay", "animation-iteration-count", "animation-direction", "animation-fill-mode", "animation-play-state"},
		"background":      {"background-color", "background-image", "background-position", "background-size", "background-repeat", "background-origin", "background-clip", "background-attachment"},
		"border-radius":   {"border-top-left-radius", "border-top-right-radius", "border-bottom-right-radius", "border-bottom-left-radius"},
		"columns":         {"column-width", "column-count"},
		"container":       {"container-type", "container-name"},
		"flex":            {"flex-grow", "flex-shrink", "flex-basis"},
		"flex-flow":       {"flex-direction", "flex-wrap"},
		"font":            {"font-family", "font-size", "font-stretch", "font-style", "font-variant", "font-weight", "line-height"},
		"gap":             {"row-gap", "column-gap"},
		"grid":            {"grid-template", "grid-auto-rows", "grid-auto-columns", "grid-auto-flow"},
		"grid-area":       {"grid-row", "grid-column"},
		"grid-column":     {"grid-column-start", "grid-column-end"},
		"grid-row":        {"grid-row-start", "grid-row-end"},
		"grid-template":   {"grid-template-rows", "grid-template-columns", "grid-template-areas"},
		"list-style":      {"list-style-type", "list-style-position", "list-style-image"},
		"outline":         {"outline-width", "outline-style", "outline-color"},
		"overflow":        {"overflow-x", "overflow-y"},
		"overflow-block":  {"overflow-y"},
		"overflow-inline": {"overflow-x"},
		"place-content":   {"align-content", "justify-content"},
		"place-items":     {"align-items", "justify-items"},
		"place-self":      {"align-self", "justify-self"},
		"text-decoration": {"text-decoration-line", "text-decoration-style", "text-decoration-color", "text-decoration-thickness"},
		"transition":      {"transition-property", "transition-duration", "transition-timing-function", "transition-delay", "transition-behavior"},
	}
	for _, p := range []string{"", "min-", "max-"} {
		m[p+"block-size"], m[p+"inline-size"] = []string{p + "height"}, []string{p + "width"}
	}
	axes := map[string][2]string{"block": {"top", "bottom"}, "inline": {"left", "right"}}
	for _, p := range []string{"margin", "padding", "scroll-margin", "scroll-padding", "inset", "border"} {
		side := p + "-"
		if p == "inset" {
			side = "" // top, not inset-top
		}
		m[p] = []string{side + "top", side + "right", side + "bottom", side + "left"}
		for axis, ends := range axes {
			start, end := side+ends[0], side+ends[1]
			m[p+"-"+axis], m[p+"-"+axis+"-start"], m[p+"-"+axis+"-end"] = []string{start, end}, []string{start}, []string{end}
		}
	}
	for _, kind := range []string{"width", "style", "color"} {
		for _, side := range []string{"top", "right", "bottom", "left"} {
			m["border-"+side] = append(m["border-"+side], "border-"+side+"-"+kind)
			m["border-"+kind] = append(m["border-"+kind], "border-"+side+"-"+kind)
		}
		for axis, ends := range axes {
			start, end := "border-"+ends[0]+"-"+kind, "border-"+ends[1]+"-"+kind
			b := "border-" + axis + "-"
			m[b+kind], m[b+"start-"+kind], m[b+"end-"+kind] = []string{start, end}, []string{start}, []string{end}
		}
	}
	return m
}()

// cssLonghands is what setting prop sets in the end.
func cssLonghands(prop string) []string {
	parts, ok := cssParts[prop]
	if !ok {
		return []string{prop}
	}
	var out []string
	for _, p := range parts {
		out = append(out, cssLonghands(p)...)
	}
	return out
}

// cssMeet reports whether a and b set something in common.
func cssMeet(a, b string) bool {
	if a == "all" || b == "all" {
		return !strings.HasPrefix(a, "--") && !strings.HasPrefix(b, "--")
	}
	of := cssLonghands(b)
	return slices.ContainsFunc(cssLonghands(a), func(p string) bool { return slices.Contains(of, p) })
}

// cssWithin reports whether prop sets a part of whole and nothing else.
func cssWithin(prop, whole string) bool {
	if prop == "all" || whole == "all" {
		return whole == "all"
	}
	of := cssLonghands(whole)
	return !slices.ContainsFunc(cssLonghands(prop), func(p string) bool { return !slices.Contains(of, p) })
}

func TestCSSRulesProperties(t *testing.T) {
	for _, tc := range []struct {
		a, b         string
		meet, within bool // a is within b
	}{
		{"padding-top", "padding", true, true},
		{"padding", "padding-top", true, false},
		{"padding-block", "padding-top", true, false},
		{"padding-inline", "padding-top", false, false},
		{"border", "border-left-color", true, false},
		{"border-color", "border-left", true, false},
		{"border-left-width", "border-color", false, false},
		{"border-inline-start-color", "border-left", true, true},
		{"border-radius", "border", false, false},
		{"border-collapse", "border", false, false},
		{"row-gap", "gap", true, true},
		{"row-gap", "column-gap", false, false},
		{"font", "line-height", true, false},
		{"font-size", "line-height", false, false},
		{"flex-basis", "flex", true, true},
		{"flex-direction", "flex", false, false},
		{"overflow-wrap", "overflow", false, false},
		{"overflow-block", "overflow-y", true, true},
		{"block-size", "height", true, true},
		{"max-inline-size", "max-width", true, true},
		{"max-height", "height", false, false},
		{"inset", "top", true, false},
		{"background-color", "background", true, true},
		{"color-scheme", "color", false, false},
		{"grid-area", "grid-row-end", true, false},
		{"container", "container-type", true, false},
		{"all", "width", true, false},
		{"width", "all", true, true},
		{"all", "--x", false, false},
		{"--x", "--x", true, true},
		{"--x-y", "--x", false, false},
	} {
		if meet, within := cssMeet(tc.a, tc.b), cssWithin(tc.a, tc.b); meet != tc.meet || within != tc.within || cssMeet(tc.b, tc.a) != meet {
			t.Errorf("%s and %s: meet %v, within %v", tc.a, tc.b, meet, within)
		}
	}
}
