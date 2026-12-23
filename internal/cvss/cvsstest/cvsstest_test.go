package cvsstest

import (
	"testing"

	"github.com/abno525/yars/internal/cvss"
)

// The made-up score has every rating, and 4.0 is closed again after the test
// that opened it.
func TestOpen(t *testing.T) {
	const how = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N"
	t.Run("open", func(t *testing.T) {
		Open(t)
		for impact, want := range map[string]string{
			"/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": "info",
			"/VC:N/VI:N/VA:N/SC:N/SI:N/SA:L": "low",
			"/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N": "medium",
			"/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N": "high",
			"/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": "critical",
		} {
			if got := cvss.Derive(how+impact, "none"); got != want {
				t.Errorf("%s: %s, want %s", impact, got, want)
			}
		}
	})
	if vs := cvss.Versions(); len(vs) != 1 {
		t.Errorf("still open: %v", vs)
	}
}
