package web

import (
	"image/color"
	"strconv"
	"strings"
	"testing"
)

// The finding page's Attachments panel and its Redact dialog, to the letter:
// the Report tab shares both.
func TestFindingAttachmentsMarkup(t *testing.T) {
	e := setup(t)
	redacted(t, e)
	b := e.do(t, "dora", "GET", fshort, nil, nil).Body.String()
	row := func(name, dot, purge string, size int) string {
		return `<tr><td class="mono" title="` + name + `"><span class="attn"><span class="clip">` + name + `</span>` + dot + `</span></td><td>PNG</td><td class="mono">` + strconv.Itoa(size) + ` B</td><td class="acts"><div class="actions"><a class="btn ghost sm w96" href="/e/acme/f/001/attachments/` + name + `">Open</a>` + purge + `</div></td></tr>`
	}
	panel := `<section class="panel compact" id="attachments" data-kpanel hx-get="/e/acme/f/001/attachments" hx-trigger="sse:content, sse:resync, sse:poll" hx-swap="outerHTML" data-sse>
  <div class="panelhead"><h2>Attachments <span class="qcnt">2</span></h2></div>
  <table class="table stable atttable flush">
    <thead><tr><th>Name</th><th class="c-kind">Type</th><th class="c-size">Size</th><th class="c-act">Action</th></tr></thead>
    <tbody>
      ` + row("other.png", "", `<span class="slot w96"></span>`, len(testPNG(t, color.Gray{Y: 128}))) + `
      ` + row("shot.png", `<span class="histdot" title="An earlier version is in git history"></span>`, purgeLink, len(testPNG(t, color.Black))) + "\n      " + `
    </tbody>
  </table>
`
	if got := attachmentsPanel(t, b); got != panel {
		t.Errorf("the panel:\n%s\nwant:\n%s", got, panel)
	}
	const dialog = `<dialog class="redact" id="redact" aria-label="Redact">
  <div class="panelhead">
    <h2>Redact <span class="mono" data-redact-name></span></h2>
    <div class="panel-tools">
      <span class="mono rcount" data-redact-left></span>
      <span class="mono rcount" data-redact-count>0</span>
      <button type="button" class="btn ghost sm w96" data-redact-undo>Undo</button>
    </div>
  </div>
  <div class="rstage"><canvas data-redact-canvas></canvas><pre data-redact-text hidden></pre></div>
  <div class="pfoot">
    <span class="pstate error" role="alert" data-redact-error></span>
    <button type="button" class="btn secondary sm w96" data-redact-cancel>Cancel</button>
    <button type="button" class="btn primary sm w112" data-redact-save>Save</button>
  </div>
`
	if got := between(b, `<dialog class="redact"`, "</dialog>"); got != dialog {
		t.Errorf("the dialog:\n%s", got)
	}
	ed := e.do(t, "alice", "GET", fshort+"/s/Impact/edit", nil, nil).Body.String()
	if want := `<div class="attstrip flush" data-upload="/e/acme/f/001/attachments" data-max="` + strconv.FormatInt(e.srv.attachMax(), 10) + `">`; !strings.Contains(ed, want) {
		t.Errorf("the strip:\n%s", between(ed, `<div class="attstrip`, "</label>"))
	}
}
