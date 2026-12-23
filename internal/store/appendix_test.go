package store

import (
	"testing"

	"github.com/abno525/yars/internal/config"
)

// An appendix is one of the report sections, named once, and one section stays
// that is none: the report needs its summary.
func TestCheckStructureAppendices(t *testing.T) {
	for _, tc := range []struct {
		appendices []string
		want       string
	}{
		{nil, ""},
		{[]string{"Scope"}, ""},
		{[]string{"Methodology", "Executive summary"}, ""}, // any order, the first section too
		{[]string{"Tools"}, `Appendices: "Tools" is not a report section`},
		{[]string{"scope"}, `Appendices: "scope" is not a report section`},
		{[]string{"Scope", "Scope"}, `Appendices: "Scope" twice`},
		{[]string{"Executive summary", "Scope", "Methodology", "Limitations"}, "Appendices: at least one report section must not be one"},
	} {
		c := config.Default()
		c.Appendices = tc.appendices
		got := ""
		if err := CheckStructure(c); err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%q: %q, want %q", tc.appendices, got, tc.want)
		}
	}
}
