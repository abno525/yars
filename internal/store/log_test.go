package store

import "testing"

// A log line names a finding by its ID alone: the folder's name holds the
// title's slug.
func TestLogID(t *testing.T) {
	for in, want := range map[string]string{
		"F-001-sql-injection": "F-001",
		"F-001":               "F-001",
		"001":                 "F-001",
		"7":                   "F-7",
		"custom-dir":          "?",
		"":                    "?",
		"F-abc":               "?",
		"F-0000000000001-x":   "?",
	} {
		if got := LogID(in); got != want {
			t.Errorf("LogID(%q) = %q, want %q", in, got, want)
		}
	}
}
