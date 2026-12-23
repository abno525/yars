package web

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// rtShort is the address of the test finding's copy in the retest rt.
const rtShort = "/e/rt/f/001"

// rtAssets makes the retest rt of the test finding and stores rows on its
// copy.
func (e *env) rtAssets(t *testing.T, rows ...finding.Asset) {
	t.Helper()
	e.retestOfTest(t, "rt")
	if err := e.srv.Store.UpdateAssets("rt", fdir, rows, "", wDora); err != nil {
		t.Fatal(err)
	}
}

// rtRows are the stored assets of the copy, and their base.
func (e *env) rtRows(t *testing.T) ([]finding.Asset, string) {
	t.Helper()
	ref, err := e.srv.Store.Finding("rt", fdir)
	if err != nil {
		t.Fatal(err)
	}
	return ref.F.Meta.Assets, store.AssetsHash(ref.F.Meta)
}

// rtOpened is the assets editor of the copy as alice opened it, and its form.
func (e *env) rtOpened(t *testing.T) (string, url.Values) {
	t.Helper()
	rec := e.do(t, "alice", "GET", rtShort+"/assets/edit", nil, hxReq)
	if rec.Code != 200 {
		t.Fatalf("the editor: %d %.300s", rec.Code, rec.Body.String())
	}
	return rec.Body.String(), editorForm(rec.Body.String())
}

// The copies have a Result column, in the panel and the editor; the original
// has four columns.
func TestAssetResultColumn(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.UpdateAssets("acme", fdir, []finding.Asset{{Host: "app.example"}}, "", wDora); err != nil {
		t.Fatal(err)
	}
	const head = `<th class="c-result">Result</th>`
	assets := func(b string) string {
		t.Helper()
		b = between(b, ` id="assets"`, "</section>")
		if b == "" {
			t.Fatal("no assets")
		}
		return b
	}
	for _, p := range []string{fshort, fshort + "/assets/edit"} {
		if b := assets(e.do(t, "alice", "GET", p, nil, nil).Body.String()); strings.Contains(b, "Result") || strings.Contains(b, "result_") || strings.Contains(b, "atable rt") {
			t.Errorf("%s: the original has results:\n%s", p, b)
		}
	}
	// a result in the original's own row is not drawn
	b := e.do(t, "alice", "POST", fshort+"/assets", url.Values{"op": {"draw"}, "base": {"x"}, "n": {"1"}, "host_0": {"app.example"}, "result_0": {"fixed"}}, hxReq).Body.String()
	if strings.Contains(b, "result_") || strings.Contains(b, "Fixed") {
		t.Errorf("the original's editor drew a result:\n%s", b)
	}

	e.rtAssets(t)
	b = assets(e.do(t, "alice", "GET", rtShort, nil, nil).Body.String())
	wantAll(t, "the copy without assets", b, head, `colspan="5"`, `<table class="table atable rt flush">`)
	e.srv.Store.UpdateAssets("rt", fdir, []finding.Asset{{Host: "a.example", Result: "partially_fixed"}, {Host: "b.example"}}, "", wDora)
	b = assets(e.do(t, "alice", "GET", rtShort, nil, nil).Body.String())
	wantAll(t, "the copy", b, head, `<td><span class="tag result-partially_fixed">Partially fixed</span></td>`, `<td><span class="muted">—</span></td>`)
	noInline(t, "the copy's assets", b)

	b, form := e.rtOpened(t)
	wantAll(t, "the copy's editor", b, head, `<table class="table atable aedit rt flush">`, `<select name="result_0" aria-label="Result" data-draft>`,
		`<option value="partially_fixed" selected>Partially fixed</option>`, `<option value="">—</option>`, `<option value="not_retested">Not retested</option>`)
	if !strings.Contains(b, `data-draft><option value="">—</option>`) {
		t.Errorf("— is not the first choice:\n%s", b)
	}
	if form.Get("result_0") != "partially_fixed" || !form.Has("result_1") || form.Get("result_1") != "" {
		t.Errorf("the editor sends %v", form)
	}
	noInline(t, "the copy's editor", b)
}

// A file written by hand: a result that is none of the five reads as none, and
// one of a finding that is no copy is not shown.
func TestAssetResultByHand(t *testing.T) {
	e := setup(t)
	e.retestOfTest(t, "rt")
	for _, eng := range []string{"acme", "rt"} {
		er, err := e.srv.Store.EngRepo(eng)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(er.Dir, "findings", fdir, "finding.md")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f, err := finding.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.SetMeta("assets", []finding.Asset{{Host: "a.example", Result: "maybe"}, {Host: "b.example", Result: "fixed"}}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := er.Commit([]string{"findings/" + fdir + "/finding.md"}, "by hand", gitrepo.Author{Name: "x", Email: "x@x"}); err != nil {
			t.Fatal(err)
		}
		e.srv.Store.Invalidate(eng)
	}
	b := between(e.do(t, "alice", "GET", fshort, nil, nil).Body.String(), ` id="assets"`, "</section>")
	if !strings.Contains(b, "b.example") || strings.Contains(b, "Fixed") || strings.Contains(b, "maybe") || strings.Contains(b, "c-result") {
		t.Errorf("the original:\n%s", b)
	}
	b = between(e.do(t, "alice", "GET", rtShort, nil, nil).Body.String(), ` id="assets"`, "</section>")
	if !strings.Contains(b, `<span class="muted">—</span>`) || !strings.Contains(b, "result-fixed") || strings.Contains(b, "maybe") {
		t.Errorf("the copy:\n%s", b)
	}
	b, form := e.rtOpened(t)
	if strings.Contains(b, "maybe") || !form.Has("result_0") || form.Get("result_0") != "" || form.Get("result_1") != "fixed" {
		t.Errorf("the copy's editor sends %v", form)
	}
}

// A result is saved from the editor as the acting account; one on the
// original is refused, and the typed row stays.
func TestAssetResultSaved(t *testing.T) {
	e := setup(t)
	e.rtAssets(t, finding.Asset{Host: "a.example"}, finding.Asset{Host: "b.example"})
	_, form := e.rtOpened(t)
	form.Set("result_0", "fixed")
	form.Set("result_1", "not_fixed")
	rec := e.do(t, "alice", "POST", rtShort+"/assets", form, hxReq)
	b := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("save %d:\n%s", rec.Code, b)
	}
	wantAll(t, "the saved panel", b, `<span class="tag result-fixed">Fixed</span>`, `<span class="tag result-not_fixed">Not fixed</span>`)
	if rows, _ := e.rtRows(t); len(rows) != 2 || rows[0].Result != "fixed" || rows[1].Result != "not_fixed" {
		t.Fatalf("stored %+v", rows)
	}
	// what no choice offers
	_, form = e.rtOpened(t)
	form.Set("result_0", "maybe")
	if rec := e.do(t, "alice", "POST", rtShort+"/assets", form, hxReq); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "asset 1: retest result must be") {
		t.Errorf("an unknown result: %d\n%s", rec.Code, rec.Body.String())
	}
	// an account outside the team saves none
	if rec := e.do(t, "bob", "POST", rtShort+"/assets", form, hxReq); rec.Code == 200 {
		t.Error("bob saved the copy's assets")
	}
	// the original
	rec = e.do(t, "alice", "POST", fshort+"/assets", url.Values{"base": {e.assetsBase(t)}, "n": {"1"}, "host_0": {"typed.example"}, "result_0": {"fixed"}}, hxReq)
	if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, `value="typed.example"`) || !strings.Contains(b, "is not a retest finding") {
		t.Errorf("a result on the original: %d\n%s", rec.Code, b)
	}
}

// The picks survive a conflict, a refusal, Add row, Remove, Restore and a
// refused Save all; an editor that holds a pick only is unsaved.
func TestAssetResultConflictKeepsPicks(t *testing.T) {
	e := setup(t)
	e.rtAssets(t, finding.Asset{Host: "a.example"}, finding.Asset{Host: "b.example"})
	_, form := e.rtOpened(t)
	form.Set("result_0", "fixed")
	form.Set("result_1", "risk_accepted")
	picked := func(what, b string, want ...string) {
		t.Helper()
		got := editorForm(b)
		for i, w := range want {
			if k := "result_" + strconv.Itoa(i); got.Get(k) != w {
				t.Errorf("%s: %s is %q, want %q", what, k, got.Get(k), w)
			}
		}
		if !strings.Contains(b, " data-guard data-unsaved>") || !strings.Contains(b, `<select name="result_0" aria-label="Result" data-draft data-dirty>`) {
			t.Errorf("%s: not unsaved:\n%s", what, b)
		}
	}
	post := func(path string, f url.Values, code int) string {
		t.Helper()
		rec := e.do(t, "alice", "POST", path, f, hxReq)
		if rec.Code != code {
			t.Fatalf("%d, want %d:\n%s", rec.Code, code, rec.Body.String())
		}
		return rec.Body.String()
	}
	for op, want := range map[string][]string{"add": {"fixed", "risk_accepted", ""}, "del-0": {"risk_accepted"}, "draw": {"fixed", "risk_accepted"}} {
		form.Set("op", op)
		picked(op, post(rtShort+"/assets", form, 200), want...)
	}
	form.Del("op")
	form.Set("port_0", "http")
	picked("refused", post(rtShort+"/assets", form, 400), "fixed", "risk_accepted")
	picked("a refused Save all", post(rtShort+"/save-all", allForm(sent{"assets", form}), 400), "fixed", "risk_accepted")
	form.Del("port_0")
	// another result meanwhile is a conflict: it is part of the base
	if err := e.srv.Store.UpdateAssets("rt", fdir, []finding.Asset{{Host: "a.example", Result: "not_fixed"}, {Host: "b.example"}}, "", wDora); err != nil {
		t.Fatal(err)
	}
	b := post(rtShort+"/assets", form, 409)
	picked("a conflict", b, "fixed", "risk_accepted")
	// a second Save writes the picks
	post(rtShort+"/assets", editorForm(b), 200)
	if rows, _ := e.rtRows(t); rows[0].Result != "fixed" || rows[1].Result != "risk_accepted" {
		t.Fatalf("stored %+v", rows)
	}
}

// The fields the script keeps of a draft are enough to draw the picks again.
func TestAssetResultDraft(t *testing.T) {
	e := setup(t)
	e.rtAssets(t, finding.Asset{Host: "a.example", Result: "fixed"}, finding.Asset{Host: "b.example"})
	b, _ := e.rtOpened(t)
	draft := draftOf(t, b, rtShort+"/assets")
	if draft.Get("result_0") != "fixed" || !draft.Has("result_1") {
		t.Fatalf("the draft holds %v", draft)
	}
	draft.Set("result_1", "not_retested")
	draft.Set("op", "draw")
	rec := e.do(t, "alice", "POST", rtShort+"/assets", draft, hxReq)
	if got := editorForm(rec.Body.String()); rec.Code != 200 || got.Get("result_0") != "fixed" || got.Get("result_1") != "not_retested" {
		t.Errorf("restored: %d %v", rec.Code, got)
	}
}

// Save all writes a pick, and an editor left as it opened writes nothing.
func TestSaveAllAssetResult(t *testing.T) {
	e := setup(t)
	e.rtAssets(t, finding.Asset{Host: "a.example", Result: "fixed"}, finding.Asset{Host: "b.example"})
	_, form := e.rtOpened(t)
	before, _ := e.rtRows(t)
	if rec := e.do(t, "alice", "POST", rtShort+"/save-all", allForm(sent{"assets", form}), hxReq); rec.Code != 200 {
		t.Fatalf("untouched: %d\n%s", rec.Code, rec.Body.String())
	}
	if now, _ := e.rtRows(t); len(now) != 2 || now[0] != before[0] || now[1] != before[1] {
		t.Fatalf("untouched wrote %+v", now)
	}
	form.Set("result_1", "not_fixed")
	rec := e.do(t, "alice", "POST", rtShort+"/save-all", allForm(sent{"assets", form}), hxReq)
	if b := rec.Body.String(); rec.Code != 200 || !strings.Contains(b, `<span class="tag result-not_fixed">Not fixed</span>`) {
		t.Fatalf("save all: %d\n%s", rec.Code, b)
	}
	if now, _ := e.rtRows(t); now[0].Result != "fixed" || now[1].Result != "not_fixed" {
		t.Fatalf("stored %+v", now)
	}
}

// A copy's editor sends five fields a row, so it opens on fewer rows.
func TestRetestAssetsEditorOnlyOnAListItSends(t *testing.T) {
	e := setup(t)
	rows := make([]finding.Asset, maxRetestAssets+1)
	for i := range rows {
		rows[i] = finding.Asset{Host: fmt.Sprintf("h%d.example", i), Result: "not_retested"}
	}
	e.rtAssets(t, rows[:maxRetestAssets]...)
	_, form := e.rtOpened(t)
	if n := 5*maxRetestAssets + 2; len(form) != n {
		t.Fatalf("the form has %d fields, want %d", len(form), n)
	}
	form.Set("result_"+strconv.Itoa(maxRetestAssets-1), "fixed")
	if rec := e.do(t, "alice", "POST", rtShort+"/save-all", allForm(sent{"assets", form}), hxReq); rec.Code != 200 {
		t.Fatalf("save all: %d %.300s", rec.Code, rec.Body.String())
	}
	if got, _ := e.rtRows(t); len(got) != maxRetestAssets || got[maxRetestAssets-1].Result != "fixed" {
		t.Fatalf("stored %d rows", len(got))
	}
	if err := e.srv.Store.UpdateAssets("rt", fdir, rows, "", wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "GET", rtShort+"/assets/edit", nil, hxReq); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("a row more: %d", rec.Code)
	}
	if b := between(e.do(t, "alice", "GET", rtShort, nil, nil).Body.String(), ` id="assets"`, "</section>"); strings.Contains(b, "/assets/edit") {
		t.Error("a row more: Edit is on")
	}
	// the size counts the results too
	long := []finding.Asset{{Note: strings.Repeat("a", formMax-1060)}}
	if assetsSendable(long, true) || !assetsSendable(long, false) {
		t.Error("the result is not counted in the form's size")
	}
}

// Beside the chat the column of the results takes its room from Host, Port
// and Note, so URL keeps some: the table is 615px wide in a window of 1280 and
// 775px in one of 1440, and the editor has the Remove column too. A port of
// five digits is whole in its field. The widths on the screen are checked in a
// browser.
func TestAssetResultsFitBesideTheChat(t *testing.T) {
	css := stylesheet(t)
	find := func(what, re string) (int, []int) {
		t.Helper()
		m := regexp.MustCompile(`(?m)` + re).FindStringSubmatchIndex(css)
		if m == nil {
			t.Fatalf("no rule for %s", what)
		}
		var ns []int
		for i := 2; i < len(m); i += 2 {
			n, _ := strconv.Atoi(css[m[i]:m[i+1]])
			ns = append(ns, n)
		}
		return m[0], ns
	}
	_, host := find("Host", `^\.atable\.rt th\.c-host \{ width: (\d+)%; \}`)
	_, port := find("Port", `^\.atable\.rt th\.c-port \{ width: (\d+)px; \}`)
	_, note := find("Note", `^\.atable\.rt th\.c-note \{ width: (\d+)%; \}`)
	_, result := find("Result", `^\.atable\.rt th\.c-result \{ width: (\d+)px; \}`)
	_, x := find("Remove", `^\.atable th\.c-x \{ width: (\d+)px; \}`)
	_, cell := find("a cell of the editor", `^\.atable\.aedit td \{ height: 48px; padding: 0 (\d+)px; \}`)
	_, field := find("a field of the editor", `^\.atable\.aedit\.rt input \{ padding: 0 (\d+)px; \}`)
	_, narrow := find("the editor in a narrow panel", `^@container \(width < (\d+)px\) \{ \.atable\.aedit\.rt th\.c-host \{ width: (\d+)%; \} \.atable\.aedit\.rt th\.c-note \{ width: (\d+)%; \} \}`)
	for _, table := range []int{615, 775} {
		h, n := host[0], note[0]
		if table < narrow[0] {
			h, n = narrow[1], narrow[2]
		}
		if u := table - table*(h+n)/100 - port[0] - result[0] - x[0]; u < 120 {
			t.Errorf("URL gets %dpx of %dpx in the editor", u, table)
		}
	}
	// five digits of 7.8px (IBM Plex Mono at 13px), inside the field's border
	if in := port[0] - 2*cell[0] - 2*field[0] - 2; in < 39 {
		t.Errorf("a port has %dpx in its field, five digits need 39px", in)
	}
	wantAll(t, "style.css", css, ".atable.aedit select { width: 100%; height: 32px;")
}

// A choice in a select a draft keeps is unsaved: Cancel asks, the draft is
// written.
func TestPickCountsAsUnsaved(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "yarsDirty", jsFunc(t, js, "function yarsDirty(scope)", "\n}\n"), "scope.querySelectorAll('form[data-guard] select[data-draft]'), yarsPicked)")
	wantAll(t, "yarsPicked", jsFunc(t, js, "function yarsPicked(s)", "\n}\n"), "var held = s.options[yarsSelectHeld(s)];", "return !!held && yarsDraftValue(s) !== held.value;")
}
