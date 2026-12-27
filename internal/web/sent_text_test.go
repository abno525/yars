package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The text boxes a request's answer draws again take no letters while it is
// out: what is typed then would go with the answer. A GET sends no text and
// leaves them alone; a box that was read-only before stays so. No test runs the
// scripts: these are pins of their text.
func TestTextBoxesWaitForTheAnswer(t *testing.T) {
	js := script(t, "app.js")
	// beforeSend, not beforeRequest: nothing can stop the request any more, so
	// each one that shuts the boxes also ends
	inOrder(t, "sent", jsFunc(t, js, "document.addEventListener('htmx:beforeSend', function (evt) {", "\n});"),
		"evt.detail.requestConfig.verb === 'get'", "return;",
		"el.id === 'save-all' ? yarsSaveAllForms(el) : [evt.detail.target]", "querySelectorAll('textarea, input')",
		"if (i.readOnly && !i.yarsShut) return;", "i.yarsShut = (i.yarsShut || 0) + 1;", "i.readOnly = true;", "x.yarsShut.push(i);")
	// a refused one, or one without an answer, swaps nothing: they open again
	wantAll(t, "answered", js, "(evt.detail.xhr && evt.detail.xhr.yarsShut || []).forEach(function (i) { if (!--i.yarsShut) i.readOnly = false; });")
}

// Every reason box of the CVSS editor has an id: htmx gives the focus and the
// caret back to the box of the same id when a choice draws the editor again.
func TestReasonBoxesHaveIDs(t *testing.T) {
	e := setup(t)
	ids := regexp.MustCompile(`<textarea name="reason_([A-Za-z]+)" id="reason-([A-Za-z]+)"`)
	form := vecForm(map[string]string{"AC": "H", "allreasons": "1", "severity": "low", "rating": "high"})
	rec := e.do(t, "alice", "POST", fpath+"/cvss/calc", form, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, b)
	}
	boxes := strings.Count(b, `<textarea name="reason_`)
	if boxes != 9 {
		t.Fatalf("%d reason boxes, want the 8 metrics and the severity:\n%s", boxes, b)
	}
	found := ids.FindAllStringSubmatch(b, -1)
	if len(found) != boxes {
		t.Errorf("%d of %d reason boxes have an id", len(found), boxes)
	}
	for _, m := range found {
		if m[1] != m[2] {
			t.Errorf("the box of %s has the id of %s", m[1], m[2])
		}
	}
}
