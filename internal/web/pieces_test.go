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

// The editors whose foot is a message, Restore, Cancel and Save draw one piece.
func TestEditorFootIsWrittenOnce(t *testing.T) {
	for file, editor := range map[string]string{"assets.html": "assets", "refs.html": "refs", "details.html": "details", "lists.html": "list", "eng_coverage.html": "coverage"} {
		ed := between(templateText(t, file), `{{define "`+editor+`_editor"}}`, "</form>")
		if !strings.Contains(ed, `{{template "editor_foot" `) || strings.Contains(ed, "pfoot") {
			t.Errorf("%s draws a foot of its own", file)
		}
	}
}

// Edit in the head of a panel, or the lock in its place, is one piece. CVSS has
// its own: its button says Calculate when there is no score.
func TestEditToolIsWrittenOnce(t *testing.T) {
	files, err := templateFS.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		n := strings.Count(templateText(t, f.Name()), `aria-keyshortcuts="E" data-kskip hx-get=`)
		want := 0
		if f.Name() == "partials.html" || f.Name() == "cvss.html" {
			want = 1
		}
		if n != want {
			t.Errorf("%s writes the button %d times, want %d", f.Name(), n, want)
		}
	}
}
