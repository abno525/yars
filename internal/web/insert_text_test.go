package web

import (
	"strings"
	"testing"
)

// Insert, a file's link and Quote request write into a text box as a key does:
// the page hears of it (the draft, the dot in the heading), and Undo takes it
// back. Only the browser's own insert keeps the steps of Undo, and it writes
// where the focus is: into no other box. No test runs the scripts: these are
// pins of their text.
func TestInsertedTextIsAsTyped(t *testing.T) {
	app, up := script(t, "app.js"), script(t, "upload.js")
	inOrder(t, "yarsPut", jsFunc(t, app, "function yarsPut(ta, s, e, text) {", "\n}\n"),
		"if (document.activeElement === ta) {", "ta.setSelectionRange(s, e);", "if (document.execCommand('insertText', false, text)) return;", "}",
		"ta.value = ta.value.slice(0, s) + text + ta.value.slice(e);", "ta.dispatchEvent(new Event('input', {bubbles: true}));")
	ins := jsFunc(t, up, "function yarsInsert(form, text, late)", "\n}\n")
	// the person's own Insert takes the focus first; a file that ends late does not
	inOrder(t, "yarsInsert", ins, "if (!late || !at || at === document.body) ta.focus({preventScroll: true});", "yarsPut(ta, s, e, pre + text + '\\n');",
		// the preview listens to keys
		"htmx.trigger(ta, 'keyup');")
	inOrder(t, "Quote request", jsFunc(t, app, "// Quote request: ", "\n});"), "ta.focus();", "yarsPut(ta, s, e, pre + b.getAttribute('data-quote'));")
	for name, js := range map[string]string{"app.js": app, "upload.js": up} {
		if strings.Contains(js, "ta.value = v.slice(") {
			t.Errorf("%s writes into a text box without a word to the page", name)
		}
	}
}

// A file that ends while an input method writes a word waits with its link.
func TestALateLinkWaitsForAnInputMethod(t *testing.T) {
	ins := jsFunc(t, script(t, "upload.js"), "function yarsInsert(form, text, late)", "\n}\n")
	inOrder(t, "yarsInsert", ins, "if (late && ta === yarsComposing) {", "ta.addEventListener('compositionend', function () { setTimeout(function () { yarsInsert(form, text, late); }, 0); }, {once: true});", "return;", "yarsPut(")
}
