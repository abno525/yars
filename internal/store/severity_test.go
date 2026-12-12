package store

import (
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// The vectors of the severity tests, named by their score: 9.8 and 9.1 are
// critical, 8.1 is high.
const (
	vec98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	vec91 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	vec81 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
)

// A severity that is not the vector's rating counts only with a reason;
// without a valid vector the stored severity is the severity.
func TestSeverityOf(t *testing.T) {
	for _, c := range []struct {
		sev, cvss, reason string
		want              string
		over              bool
	}{
		{"medium", vec98, "lab host", "medium", true},
		{"medium", vec98, "", "critical", false},
		{"medium", vec98, "  \r\n ", "critical", false},
		{"critical", vec98, "lab host", "critical", false},
		{"", vec98, "lab host", "critical", false},
		{"medium", "", "lab host", "medium", false},
		{"medium", "8.1", "lab host", "medium", false},
	} {
		m := finding.Meta{Severity: c.sev, CVSS: c.cvss, SeverityReason: c.reason}
		if got := SeverityOf(m); got != c.want {
			t.Errorf("%+v: severity %q, want %q", c, got, c.want)
		}
		rating, over := Override(m)
		wantRating := ""
		if c.cvss == vec98 {
			wantRating = "critical"
		}
		if over != c.over || rating != wantRating {
			t.Errorf("%+v: rating %q, override %v", c, rating, over)
		}
	}
	if got := CleanSeverityReason(" \r\none\r\ntwo \r\n"); got != "one\ntwo" {
		t.Errorf("cleaned reason %q", got)
	}
}
