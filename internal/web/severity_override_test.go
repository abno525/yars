package web

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// The vectors of the severity tests, named by their score: 9.8 and 9.1 are
// critical, 8.1 is high.
const (
	vec98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	vec91 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	vec81 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
)

// rated gives the test finding the vector 9.8, with the reasons it needs.
func (e *env) rated(t *testing.T) {
	t.Helper()
	reasons := map[string]string{"C": "reads every table", "I": "writes every table", "A": "drops the database"}
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec98, reasons, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
}

// setSeverity sets the test finding's severity over its vector as user; the
// rating itself, without a reason, ends an override.
func (e *env) setSeverity(t *testing.T, user config.User, sev, reason string) {
	t.Helper()
	if _, err := e.srv.Store.UpdateCVSSRows("acme", fdir, store.CVSSChange{Severity: &sev, SeverityReason: reason}, e.authorOf(user)); err != nil {
		t.Fatal(err)
	}
}

// override gives the test finding 9.8 with its reasons, and sev over it.
func (e *env) override(t *testing.T, sev, reason string) {
	t.Helper()
	e.rated(t)
	e.setSeverity(t, wAlice, sev, reason)
}

// pushMeta sets key of the test finding's file (nil removes it) and commits
// it, as a push would bring it.
func (e *env) pushMeta(t *testing.T, key string, val any) {
	t.Helper()
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.F.SetMeta(key, val); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "finding.md"), ref.F.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	er, err := e.srv.Store.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := er.Commit([]string{"findings/" + fdir + "/finding.md"}, "push", gitrepo.Author{Name: "x", Email: "x@x"}); err != nil {
		t.Fatal(err)
	}
}

// The read panel's table starts with the overridden severity and its reason,
// also where no metric has a reason; without an override it has no such row.
func TestOverrideShownInPanel(t *testing.T) {
	e := setup(t)
	panel := func() string {
		t.Helper()
		return e.do(t, "alice", "GET", fshort+"/cvss", nil, nil).Body.String()
	}
	body := func(b string) string {
		return strings.TrimSpace(strings.TrimPrefix(between(b, "<tbody>", "</tbody>"), "<tbody>"))
	}
	e.rated(t)
	if b := panel(); !strings.Contains(b, "reads every table") || strings.Contains(b, `class="c-metric">Severity</th>`) {
		t.Fatalf("without an override:\n%s", b)
	}
	e.setSeverity(t, wAlice, "medium", "lab host")
	const row = `<tr><th scope="row" class="c-metric">Severity</th><td class="c-chosen nsval">medium</td><td class="text">lab host</td></tr>`
	if b := body(panel()); !strings.HasPrefix(b, row) || !strings.Contains(b, "reads every table") {
		t.Fatalf("the first row is not the severity's:\n%s", b)
	}
	e.setSeverity(t, wAlice, "medium", `<script>alert(1)</script>`)
	if b := panel(); strings.Contains(b, "<script>") || !strings.Contains(b, `<td class="text">&lt;script&gt;alert(1)&lt;/script&gt;</td>`) {
		t.Fatalf("the reason is not escaped:\n%s", b)
	}

	// every metric at the team standard and no reason: the table is the
	// severity's alone
	c := e.srv.conf()
	c.CVSS.Standard = maps.Clone(c.CVSS.Standard)
	c.CVSS.Standard["C"], c.CVSS.Standard["I"], c.CVSS.Standard["A"] = "H", "H", "H"
	e.srv.Store.SetConfig(c)
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec98, map[string]string{"C": "", "I": "", "A": ""}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	e.setSeverity(t, wAlice, "medium", "lab host")
	if b := body(panel()); b != row {
		t.Fatalf("the severity alone:\n%s", b)
	}
	e.setSeverity(t, wAlice, "critical", "")
	if b := panel(); strings.Contains(b, "reasons-view") {
		t.Fatalf("a table without a row:\n%s", b)
	}
}

// The head marks an overridden severity beside the vector's score, in the
// page, in the head's own refresh and in what a Save sends along. One that
// follows the vector has no mark, and neither have the lists.
func TestOverrideMarksHead(t *testing.T) {
	e := setup(t)
	const over = `<span class="tag sev-medium over">medium</span><span class="tag score">9.8</span></span>`
	const none = `<span class="tag sev-critical">critical</span><span class="tag score">9.8</span></span>`
	pills := func(what, want string) {
		t.Helper()
		for _, p := range []string{fshort, fshort + "/head"} {
			if b := e.do(t, "alice", "GET", p, nil, nil).Body.String(); !strings.Contains(b, `<span id="sevpill" class="sevpill">`+want) {
				t.Fatalf("%s, %s:\n%s", what, p, between(b, `id="sevpill"`, `class="muted by"`))
			}
		}
	}
	e.rated(t)
	pills("without an override", none)
	e.setSeverity(t, wAlice, "medium", "lab host")
	pills("with an override", over)
	form := e.opened(t, "alice", "/cvss/edit")
	form.Set("reason_C", "reads most tables")
	rec := e.do(t, "alice", "POST", fshort+"/cvss", form, hxReq)
	if b := rec.Body.String(); rec.Code != 200 || !strings.Contains(b, `<span id="sevpill" class="sevpill" hx-swap-oob="true">`+over) {
		t.Fatalf("after a Save: %d\n%s", rec.Code, b)
	}
	for _, p := range []string{"/e/acme", "/e/acme/board", "/inbox"} {
		if b := e.do(t, "alice", "GET", p, nil, nil).Body.String(); strings.Contains(b, ` over"`) || p == "/e/acme" && !strings.Contains(b, "sev-medium") {
			t.Errorf("%s marks the severity, or does not show it:\n%s", p, b)
		}
	}
	// a severity that differs without a reason is no override
	e.pushMeta(t, "severity_reason", nil)
	pills("a stale severity", none)

	// the mark takes its width from the padding: the tag's box and text stay
	css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String()
	wantAll(t, "style.css", css, ".sevpill .tag.over { padding: 0 5px; border: 2px dashed var(--ink); background-clip: padding-box; }",
		".reasons-view td.c-chosen { font-weight: 600; overflow-wrap: anywhere; }")
}

// A retest shows the original's severity as the original has it.
func TestRetestOriginalOverride(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	e.retestOfTest(t, "rt")
	b := e.do(t, "alice", "GET", "/e/rt/f/F-001-sql-injection", nil, nil).Body.String()
	if orig := between(b, `<details class="panel compact orig">`, "</details>"); !strings.Contains(orig, `<span class="tag sev-medium">medium</span>`) {
		t.Fatalf("the original:\n%s", orig)
	}
}
