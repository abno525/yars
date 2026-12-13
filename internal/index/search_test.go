package index

import (
	"slices"
	"testing"
)

// The words of a search: lowercased, each once, in the order typed; words in
// quotes stay together, with one space between them.
func TestWords(t *testing.T) {
	for in, want := range map[string][]string{
		"Click  FRAME":       {"click", "frame"},
		`"two  words" x`:     {"two words", "x"},
		"\"two\n\twords\" x": {"two words", "x"},
		`a "open phrase`:     {"a", "open phrase"},
		`""`:                 nil,
		`" "`:                nil,
		"":                   nil,
		" \t ":               nil,
		"sql SQL":            {"sql"},
		`sql "SQL"`:          {"sql"},
		`pre"in side"post`:   {"pre", "in side", "post"},
		"ÄÖ Ω":               {"äö", "ω"},
	} {
		if got := Words(in); !slices.Equal(got, want) {
			t.Errorf("Words(%q) = %q, want %q", in, got, want)
		}
	}
}
