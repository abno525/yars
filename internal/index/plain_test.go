package index

import (
	"strings"
	"testing"
)

// Plain drops Markdown structure only, never the text's own characters, and
// cuts nothing.
func TestPlain(t *testing.T) {
	for in, want := range map[string]string{
		"<script>alert(1)</script>":    "<script>alert(1)</script>",
		"C# and #12 and 2*3 and a__b":  "C# and #12 and 2*3 and a__b",
		"x > y, then y >= z":           "x > y, then y >= z",
		"Spell out SQL\n\n> SQL":       "Spell out SQL SQL",
		"> quoted\n>> nested":          "quoted nested",
		"## Heading\ntext":             "Heading text",
		"**bold** and `code` and *em*": "bold and code and em",
		"__under__ line":               "under line",
		"keep `a > b` as text":         "keep a > b as text",
		"a*b*c stays":                  "a*b*c stays",
		"run\n```sh\ncurl -i x\n```":   "run curl -i x",
		"**a** **b** and *c* *d*":      "a b and c d",
		"~~~\ncurl\n~~~":               "curl",
		" \n\n ":                       "",
	} {
		if got := Plain(in); got != want {
			t.Errorf("Plain(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.TrimSpace(strings.Repeat("a sentence of the text ", 400))
	if got := Plain(long); got != long {
		t.Errorf("a text of %d bytes came back with %d", len(long), len(got))
	}
}
