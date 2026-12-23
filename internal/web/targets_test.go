package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

const (
	targetsIn  = "/e/acme/report/targets/in"
	targetsOut = "/e/acme/report/targets/out"
)

// scope is acme's scope lists.
func (e *env) scope(t *testing.T) store.Scope {
	t.Helper()
	sc, err := e.srv.Store.Scope("acme")
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// setTargets saves one list over whatever is there.
func (e *env) setTargets(t *testing.T, list string, rows ...store.ScopeTarget) {
	t.Helper()
	if err := e.srv.Store.UpdateTargets("acme", list, rows, "", wDora); err != nil {
		t.Fatal(err)
	}
}

// writeScope writes the scope file as somebody on the server could.
func (e *env) writeScope(t *testing.T, body string) {
	t.Helper()
	p := filepath.Join(e.dir, "engagements", "acme", "report", "scope.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// targetsForm1 is the editor's form over base: target, note, target, note, …
func targetsForm1(base string, cells ...string) url.Values {
	f := url.Values{"base": {base}, "n": {strconv.Itoa(len(cells) / 2)}}
	for i := 0; i+1 < len(cells); i += 2 {
		f.Set("target_"+strconv.Itoa(i/2), cells[i])
		f.Set("note_"+strconv.Itoa(i/2), cells[i+1])
	}
	return f
}

// postTargets posts f and returns the answer, which must have code.
func (e *env) postTargets(t *testing.T, user, path string, f url.Values, code int) string {
	t.Helper()
	rec := e.do(t, user, "POST", path, f, map[string]string{"HX-Request": "true"})
	if rec.Code != code {
		t.Fatalf("%v by %s: %d, want %d\n%s", f, user, rec.Code, code, rec.Body.String())
	}
	return rec.Body.String()
}

func TestRowOp(t *testing.T) {
	rows := []int{1, 2, 3}
	for _, c := range []struct {
		op   string
		most int
		want []int
		ok   bool
	}{
		{"add", 4, []int{1, 2, 3, 0}, true}, {"add", 3, rows, true}, {"draw", 3, rows, true},
		{"del-0", 3, []int{2, 3}, true}, {"del-2", 3, []int{1, 2}, true}, {"del-3", 3, rows, true}, {"del--1", 3, rows, true}, {"del-x", 3, rows, true},
		{"", 3, rows, false}, {"save", 3, rows, false},
	} {
		if got, ok := rowOp(rows, c.op, c.most); ok != c.ok || !slices.Equal(got, c.want) {
			t.Errorf("%q: %v %v", c.op, got, ok)
		}
		if !slices.Equal(rows, []int{1, 2, 3}) {
			t.Fatalf("%q changed the rows it was given: %v", c.op, rows)
		}
	}
	for n, want := range map[string]int{"": 0, "x": 0, "-1": 0, "1": 1, "900000000": 2} {
		if got := rowCount(url.Values{"n": {n}, "a": {""}}); got != want {
			t.Errorf("n=%q: %d rows", n, got)
		}
	}
}

func TestTargetsPanelAndEditor(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", reportPath, nil, nil).Body.String()
	col := between(b, `<div class="finding-main">`, "<aside")
	last := -1
	for _, want := range []string{`id="s-methodology"`, `id="targets-in"`, "<h2>Targets</h2>", `id="targets-out"`, "<h2>Out of scope</h2>", `id="attachments"`} {
		i := strings.Index(col, want)
		if i <= last {
			t.Fatalf("%s is not in its place:\n%s", want, col)
		}
		last = i
	}
	wantAll(t, "the empty panel", between(col, `id="targets-in"`, "</section>"), `<span class="badge0">0</span>`, `<th class="c-target">Target</th><th>Note</th>`,
		`<tr class="emptyrow"><td colspan="2">—</td></tr>`, `aria-keyshortcuts="E" data-kskip hx-get="`+targetsIn+`/edit"`, `<span class="pstate error" title=""></span>`)

	ed := e.do(t, "alice", "GET", targetsIn+"/edit", nil, nil).Body.String()
	noInline(t, "the editor", ed)
	wantAll(t, "an empty list's editor", ed, `class="panel editing" id="targets-in"`, `name="n" value="1" data-draft`, `name="target_0" value=""`, `name="note_0" value=""`)
	if strings.Contains(ed, "data-dirty") || strings.Contains(ed, "data-unsaved") {
		t.Errorf("an empty row counts as a change:\n%s", ed)
	}

	base := editorBase(t, ed)
	b = e.postTargets(t, "alice", targetsIn, targetsForm1(base, " https://app.example/<a> ", "the shop", "", "", "10.0.0.0/8", ""), http.StatusOK)
	noInline(t, "the panel", b)
	wantAll(t, "the saved panel", b, `class="panel" id="targets-in"`, `<span class="badge">2</span>`,
		`<td class="clip mono" title="https://app.example/&lt;a&gt;">https://app.example/&lt;a&gt;</td><td class="clip" title="the shop">the shop</td>`)
	if got := e.lastCommit(t); got != "alice|report: edit targets" {
		t.Errorf("commit %q", got)
	}
	in := []store.ScopeTarget{{Target: "https://app.example/<a>", Note: "the shop"}, {Target: "10.0.0.0/8"}}
	if sc := e.scope(t); !slices.Equal(sc.Targets, in) || len(sc.OutOfScope) != 0 {
		t.Errorf("stored %+v", sc)
	}

	// the other list has a base of its own
	outBase := store.TargetsHash(nil)
	e.postTargets(t, "bob", targetsOut, targetsForm1(outBase, "mail.example", "a third party's"), http.StatusOK)
	if got := e.lastCommit(t); got != "bob|report: edit out of scope" {
		t.Errorf("commit %q", got)
	}
	if sc := e.scope(t); !slices.Equal(sc.Targets, in) || !slices.Equal(sc.OutOfScope, []store.ScopeTarget{{Target: "mail.example", Note: "a third party's"}}) {
		t.Errorf("stored %+v", sc)
	}
	if b := e.do(t, "bob", "GET", targetsOut, nil, nil).Body.String(); !strings.Contains(b, "mail.example") || strings.Contains(b, "app.example") {
		t.Errorf("the panel of the other list:\n%s", b)
	}
	css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String()
	wantAll(t, "style.css", css, ".atable.targets th.c-target { width: 55%; }", ".atable.aedit.targets td:nth-child(2) input { font: 500 14px var(--sans); }")
}

// A refused save (400, 409) brings the typed rows back, each field unsaved. A
// refused row keeps the base it was typed over; after a conflict the second
// Save writes the rows.
func TestTargetsRefused(t *testing.T) {
	e := setup(t)
	first := store.TargetsHash(nil)
	dirty := func(b string) {
		t.Helper()
		for _, f := range []string{"target_0", "note_0"} {
			i := strings.Index(b, `name="`+f+`"`)
			if i < 0 || !strings.Contains(b[i:i+strings.Index(b[i:], ">")], "data-dirty") {
				t.Errorf("%s is not marked unsaved:\n%s", f, b)
			}
		}
	}
	e.setTargets(t, store.TargetsIn, store.ScopeTarget{Target: "theirs.example"})
	head := e.lastCommit(t)
	b := e.postTargets(t, "alice", targetsIn, targetsForm1(first, "", "a note alone"), http.StatusBadRequest)
	dirty(b)
	wantAll(t, "a refused row", b, `>row 1: a target is required</span>`, `value="a note alone"`)
	if valueOf(b, "base") != first {
		t.Error("a refused row took the base of now: its next save would write over the newer list")
	}
	for _, base := range []string{first, "none"} {
		b = e.postTargets(t, "alice", targetsIn, targetsForm1(base, "mine.example", "typed"), http.StatusConflict)
		dirty(b)
		wantAll(t, "a conflict", b, ">The list changed since you read it</span>", `value="mine.example"`, `value="typed"`)
	}
	if got := e.lastCommit(t); got != head {
		t.Errorf("a refused save made the commit %q", got)
	}
	e.postTargets(t, "alice", targetsIn, targetsForm1(valueOf(b, "base"), "mine.example", "typed"), http.StatusOK)
	if sc := e.scope(t); !slices.Equal(sc.Targets, []store.ScopeTarget{{Target: "mine.example", Note: "typed"}}) {
		t.Errorf("the second save stored %+v", sc)
	}
}

// Add row, Remove and a draft are drawn from the posted rows, over the posted
// base, and nothing is saved.
func TestTargetsAddRemoveDraw(t *testing.T) {
	e := setup(t)
	e.setTargets(t, store.TargetsIn, store.ScopeTarget{Target: "a.example"}, store.ScopeTarget{Target: "b.example"})
	head := e.lastCommit(t)
	op := func(op string, f url.Values) string {
		t.Helper()
		f.Set("op", op)
		return e.postTargets(t, "alice", targetsIn, f, http.StatusOK)
	}
	page := e.do(t, "alice", "GET", targetsIn+"/edit", nil, nil).Body.String()
	base := valueOf(page, "base")
	// the saved rows and an empty one are no change
	b := op("add", targetsForm1(base, "a.example", "", "b.example", ""))
	wantAll(t, "Add row", b, `name="n" value="3" data-draft`, `name="target_2" value=""`)
	if strings.Contains(b, "data-dirty") || strings.Contains(b, "data-unsaved") {
		t.Errorf("an empty row counts as a change:\n%s", b)
	}
	b = op("del-0", targetsForm1(base, "a.example", "", "b.example", ""))
	if wantAll(t, "Remove", b, "data-guard data-unsaved>", `name="n" value="1"`, `name="target_0" value="b.example"`); strings.Contains(b, "a.example") {
		t.Errorf("the removed row is there:\n%s", b)
	}
	b = op("del-0", targetsForm1(base, "b.example", ""))
	wantAll(t, "every row removed", b, "data-guard data-unsaved>", `name="n" value="1"`, `name="target_0" value=""`)

	draft := draftOf(t, page, targetsIn)
	draft.Set("n", "3")
	draft.Set("target_2", "c.example")
	draft.Set("note_2", "typed")
	draft.Set("base", "older")
	b = op("draw", draft)
	wantAll(t, "a draft", b, "data-guard data-unsaved>", `name="base" value="older"`, `name="target_0" value="a.example"`, `name="target_1" value="b.example"`, `name="target_2" value="c.example"`, `name="note_2" value="typed"`)

	full := make([]string, 2*store.MaxTargets)
	for i := range full {
		full[i] = "x" + strconv.Itoa(i)
	}
	if b = op("add", targetsForm1(base, full...)); !strings.Contains(b, `name="n" value="500"`) {
		t.Error("Add row goes past the limit")
	}
	if got := e.lastCommit(t); got != head {
		t.Errorf("drawing made the commit %q", got)
	}
}

func TestTargetsArchived(t *testing.T) {
	e := setup(t)
	e.setTargets(t, store.TargetsIn, store.ScopeTarget{Target: "a.example"})
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", reportPath, nil, nil).Body.String()
	if strings.Contains(b, targetsIn+"/edit") || strings.Contains(b, targetsOut+"/edit") {
		t.Error("an archived engagement offers Edit")
	}
	wantAll(t, "archived", between(b, `id="targets-in"`, "</section>"), "a.example", `<span class="slot w96 lockslot">`)
	if rec := e.do(t, "alice", "GET", targetsIn+"/edit", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("edit: %d", rec.Code)
	}
	for _, op := range []string{"", "add"} {
		f := targetsForm1("", "b.example", "")
		f.Set("op", op)
		e.postTargets(t, "alice", targetsIn, f, http.StatusForbidden)
	}
}

func TestTargetsUnknownList(t *testing.T) {
	e := setup(t)
	for _, p := range []string{"/e/acme/report/targets/both", "/e/nope/report/targets/in"} {
		for _, c := range [][2]string{{"GET", p}, {"GET", p + "/edit"}, {"POST", p}} {
			if rec := e.do(t, "dora", c[0], c[1], targetsForm1("", "a", ""), nil); rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: %d", c[0], c[1], rec.Code)
			}
		}
	}
}

func TestTargetsTeamOnly(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"}) // on no team
	for _, c := range [][2]string{{"GET", targetsIn}, {"GET", targetsIn + "/edit"}, {"POST", targetsIn}} {
		if rec := e.do(t, "pen2", c[0], c[1], targetsForm1("", "a", ""), nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d", c[0], c[1], rec.Code)
		}
	}
	if sc := e.scope(t); len(sc.Targets) != 0 {
		t.Errorf("stored %+v", sc)
	}
}

// A file that does not load (a hand edit on the server) leaves the tab
// working: both panels stand, Edit is off, and nothing writes over the file. No
// issued report lacks its targets. The log never quotes the file.
func TestTargetsBrokenFile(t *testing.T) {
	const words = "report/scope.yaml does not load"
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.writeScope(t, "targets: marker7q\n")
	b := e.do(t, "alice", "GET", reportPath, nil, nil).Body.String()
	for _, id := range []string{"in", "out"} {
		rec := e.do(t, "alice", "GET", "/e/acme/report/targets/"+id, nil, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("the panel %s: %d", id, rec.Code)
		}
		for _, p := range []string{between(b, `id="targets-`+id+`"`, "</section>"), rec.Body.String()} {
			wantAll(t, "the panel "+id, p, `<span class="pstate error" title="`+words+`">`+words+`</span>`, `<button type="button" class="btn ghost sm w96" disabled>Edit</button>`, `<tr class="emptyrow">`)
		}
	}
	wantAll(t, "the rest of the tab", b, "<h2>Methodology</h2>", "<h2>Order of findings</h2>")

	if rec := e.do(t, "alice", "GET", targetsIn+"/edit", nil, nil); rec.Code != http.StatusUnprocessableEntity || strings.TrimSpace(rec.Body.String()) != words+"; change it with git" {
		t.Errorf("edit: %d %s", rec.Code, rec.Body.String())
	}
	for _, op := range []string{"", "add"} {
		f := targetsForm1(store.TargetsHash(nil), "b.example", "")
		f.Set("op", op)
		if b := e.postTargets(t, "alice", targetsIn, f, http.StatusUnprocessableEntity); strings.TrimSpace(b) != words+"; change it with git" {
			t.Errorf("op %q: %s", op, b)
		}
	}
	if rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "rp-targets") {
		t.Errorf("the preview: %d", rec.Code)
	}
	_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "the targets cannot be read", false)

	log := e.log.Text()
	if strings.Contains(log, "marker7q") {
		t.Errorf("the log quotes the file:\n%s", log)
	}
	for _, msg := range []string{"report: the targets are not read", "export: the targets are not read"} {
		if recs := e.log.With(msg); len(recs) == 0 || recs[0].Str("eng") != "acme" || !strings.Contains(recs[0].Str("err"), words) {
			t.Errorf("no line %q:\n%s", msg, log)
		}
	}
	if body, _ := os.ReadFile(filepath.Join(e.dir, "engagements", "acme", "report", "scope.yaml")); string(body) != "targets: marker7q\n" {
		t.Errorf("the file was written over: %q", body)
	}
}

func TestIssueTargetsChanged(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
		if err := e.srv.Store.UpdateTargets("acme", store.TargetsOut, []store.ScopeTarget{{Target: "mail.example"}}, "", wAlice); err != nil {
			t.Error(err)
		}
	})
	e.notIssued(t, "acme", err, "the report changed while the file was made; issue again", true)
}

func TestSimpleTargets(t *testing.T) {
	e := setupSimple(t)
	e.postTargets(t, "ben", targetsIn, targetsForm1(store.TargetsHash(nil), "app.example", ""), http.StatusOK)
	if got := e.lastCommit(t); got != "ben|report: edit targets" {
		t.Errorf("commit %q", got)
	}
}

func TestExportIncludesTargets(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	long := "https://app.example/" + strings.Repeat("a1", 140)
	e.setTargets(t, store.TargetsIn, store.ScopeTarget{Target: long, Note: "the shop"})
	e.setTargets(t, store.TargetsOut, store.ScopeTarget{Target: "mail.example"})
	b := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
	noInline(t, "the preview", b)
	// the long one may break anywhere: it stays on the sheet
	wantAll(t, "the preview", b, "<h2>Targets</h2>", `<td><span class="rp-long">`+long+"</span></td><td>the shop</td>", "<h2>Out of scope</h2>", "<td>mail.example</td>")
}
