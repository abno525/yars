package index

import (
	"slices"
	"strings"
)

// Words cuts the text typed into a search into the words a finding must
// hold, lowercased and in the order typed. Words between quotes stay
// together as one, with one space between them; a quote left open runs to
// the end.
func Words(q string) []string {
	var out []string
	for i, part := range strings.Split(strings.ToLower(q), `"`) {
		words := strings.Fields(part)
		if i%2 == 1 { // between two quotes
			words = []string{strings.Join(words, " ")}
		}
		for _, w := range words {
			if w != "" && !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	return out
}
