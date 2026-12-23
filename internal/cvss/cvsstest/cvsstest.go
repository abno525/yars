// Package cvsstest opens CVSS 4.0 in tests, with a made-up score. Nothing but
// a test imports it.
package cvsstest

import (
	"testing"

	"github.com/abno525/yars/internal/cvss"
)

// Score is not CVSS: VC, VI and VA give 3 for High and 1 for Low, and half a
// point more when a Subsequent metric is picked and not None. It has every
// rating, and that is all.
func Score(v cvss.Vector) float64 {
	score := 0.0
	for _, k := range []string{"VC", "VI", "VA"} {
		switch v[k] {
		case "H":
			score += 3
		case "L":
			score++
		}
	}
	for _, k := range []string{"SC", "SI", "SA"} {
		if v[k] != "" && v[k] != "N" {
			return score + 0.5
		}
	}
	return score
}

// Open opens CVSS 4.0 for one test. Not in a package whose tests run in
// parallel or leave goroutines behind: Init is for those.
func Open(t testing.TB) {
	t.Helper()
	t.Cleanup(cvss.Stub40(Score))
}

// Init opens it for a whole test binary.
func Init() { cvss.Stub40(Score) }
