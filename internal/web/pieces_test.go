package web

import (
	"strings"
	"testing"
)

// What many tables show, a severity or a dash and a number in a box, is drawn
// by one piece each, so that a change of its look reaches every page.
func TestSharedPiecesAreWrittenOnce(t *testing.T) {
	files, err := templateFS.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	for piece, markup := range map[string]string{
		"sev_tag": `</span>{{else}}<span class="muted">—</span>{{end}}`,
		"count":   `<span class="badge0">`,
	} {
		var in []string
		for _, f := range files {
			for _, line := range strings.Split(templateText(t, f.Name()), "\n") {
				if strings.Contains(line, markup) && (piece != "sev_tag" || strings.Contains(line, `<span class="tag sev-{{.`)) {
					in = append(in, f.Name())
				}
			}
		}
		if len(in) != 1 || in[0] != "partials.html" {
			t.Errorf("the markup of %s is in %q, want partials.html alone", piece, in)
		}
	}
}
