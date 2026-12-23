package export

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// The team's order comes first, as it is listed; the findings it leaves out
// follow by severity and number, and an ID that is not in the report is
// skipped.
func TestOrderedByHand(t *testing.T) {
	in := Input{Cfg: config.Default()}
	for _, f := range [][2]string{{"F-001", "low"}, {"F-002", "critical"}, {"F-003", "high"}, {"F-1000", "medium"}, {"F-012", "medium"}, {"F-004", ""}} {
		in.Findings = append(in.Findings, mk(t, f[0], "T", f[1], "complete", nil))
	}
	for _, tc := range []struct{ order, want []string }{
		{nil, []string{"F-002", "F-003", "F-012", "F-1000", "F-001", "F-004"}},
		{[]string{"F-001", "F-003"}, []string{"F-001", "F-003", "F-002", "F-012", "F-1000", "F-004"}},
		{[]string{"F-099", "F-004", "F-1000", "f-001"}, []string{"F-004", "F-1000", "F-002", "F-003", "F-012", "F-001"}},
	} {
		in.Order = tc.order
		var got []string
		for _, f := range in.Ordered() {
			got = append(got, f.Meta.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("order %v: %v, want %v", tc.order, got, tc.want)
		}
	}
	if in.Findings[0].Meta.ID != "F-001" || in.Findings[1].Meta.ID != "F-002" {
		t.Error("the input's own findings were moved")
	}
}

// Every output that lists the findings has them in the team's order, in its
// tables as in its text; the severity counts stay.
func TestOrderEverywhere(t *testing.T) {
	in := reportInput(t)
	before := in.Counts()
	in.Order = []string{"F-002", "F-001"}
	want := []string{"Missing HSTS", "SQL injection", "XSS"} // by title: a document has numbers for the IDs
	script, err := json.Marshal(scriptDocs(in))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		out   string
		times int // how often it goes through the findings
	}{
		"report":     {Report(in), 2},  // the overview, the findings
		"preview":    {Preview(in), 3}, // the contents too
		"confluence": {XHTML(in, true), 1},
		"script":     {string(script), 1},
	} {
		got := slices.Compact(regexp.MustCompile(strings.Join(want, "|")).FindAllString(tc.out, -1))
		if !slices.Equal(got, slices.Repeat(want, tc.times)) {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := in.Counts(); !reflect.DeepEqual(got, before) {
		t.Errorf("counts %v, want %v", got, before)
	}
}
