package web

import (
	"net/url"
	"testing"
)

// A date's message stands under its own field, in a place kept for it, so the
// team below does not move when one comes.
func TestNewEngagementDateErrors(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/engagements/new", nil, nil).Body.String()
	wantAll(t, "the fresh form", b, `<span class="ferr" id="start-err"></span>`, `<span class="ferr" id="end-err"></span>`)
	b = e.do(t, "dora", "POST", "/engagements/new", url.Values{"id": {"beta"}, "name": {"Beta"}, "start": {"2026-05-02"}, "end": {"2026-05-01"}}, nil).Body.String()
	wantAll(t, "an end before the start", b, `<span class="ferr" id="start-err"></span>`,
		`aria-invalid="true" aria-describedby="end-err"><span class="ferr" id="end-err">Before the start</span>`)
}
