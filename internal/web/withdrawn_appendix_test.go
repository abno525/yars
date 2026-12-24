package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// goneMarker is in the text and the reason of every finding of gone.
const goneMarker = "Marker6w2k"

// gone adds a finding of alice to acme, withdrawn as as, and returns its folder.
func (e *env) gone(t *testing.T, title string, as store.WithdrawAs) string {
	t.Helper()
	st := e.srv.Store
	ref, err := st.CreateFinding("acme", title, e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", ref.Dir, "Impact", goneMarker+" in the text", "", wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.Withdraw("acme", ref.Dir, as, goneMarker+" is the reason", wAlice, nil); err != nil {
		t.Fatal(err)
	}
	return ref.Dir
}

// restore brings a withdrawn finding of acme back as a draft.
func (e *env) restore(t *testing.T, dir string) {
	t.Helper()
	if err := e.srv.Store.Transition("acme", dir, workflow.Revise, "", wAlice); err != nil {
		t.Error(err)
	}
}

// pressWith presses the card id of kind as user, for F-001 and the withdrawn
// findings in wd.
func (e *env) pressWith(t *testing.T, user, kind, id string, wd ...string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, user, "POST", "/e/acme/export", url.Values{kind: {id}, "finding": {fdir}, "withdrawn": wd}, nil)
}

// madeWith is what the job of pressWith makes.
func (e *env) madeWith(t *testing.T, user, kind, id string, wd ...string) string {
	t.Helper()
	if rec := e.pressWith(t, user, kind, id, wd...); rec.Code != http.StatusSeeOther {
		t.Fatalf("%s: %d\n%s", id, rec.Code, between(rec.Body.String(), `class="alertslot"`, "</div>"))
	}
	return e.do(t, user, "GET", jobDownload(t, e.jobEnded(t, user)), nil, nil).Body.String()
}

// withdrawnDocs is every document that lists withdrawn findings, made with wd
// ticked: what the fake pandoc read, the ZIPs, the files of the destinations and
// the preview.
func (e *env) withdrawnDocs(t *testing.T, wd ...string) map[string]string {
	t.Helper()
	docs := map[string]string{}
	for _, id := range []string{"pdf", "docx"} {
		docs[id] = e.madeWith(t, "dora", "download", id, wd...)
	}
	docs["ZIP"] = string(inZip(t, e.pressWith(t, "dora", "download", "zip", wd...).Body.Bytes(), "acme/index.html"))
	docs["Full ZIP"] = string(inZip(t, e.pressWith(t, "dora", "download", "full", wd...).Body.Bytes(), "acme/report.html"))
	docs["Confluence file"] = e.do(t, "dora", "GET", jobDownload(t, e.follow(t, "dora", e.pressWith(t, "dora", "dest", "confluence", wd...))), nil, nil).Body.String()
	rec := e.do(t, "dora", "GET", "/e/acme/export/preview?"+url.Values{"finding": {fdir}, "withdrawn": wd}.Encode(), nil, nil)
	docs["preview"] = between(rec.Body.String(), `<div class="paper preview-doc"`, "</main>")
	docs["pandoc destination"] = e.madeWith(t, "dora", "dest", "docx", wd...)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Unreport, "again", wDora); err != nil { // it marks reported
		t.Fatal(err)
	}
	return docs
}

// withdrawnPanel is the Withdrawn panel of an Export page.
func withdrawnPanel(t *testing.T, b string) string {
	t.Helper()
	const open = `<section class="panel compact pickpanel">`
	parts := strings.Split(b, open)
	if len(parts) != 3 {
		t.Fatalf("%d pick panels", len(parts)-1)
	}
	p, _, _ := strings.Cut(parts[2], "</section>")
	return p
}

// The Export page lists the withdrawn findings in a panel of their own below the
// others, none of them ticked, in the simple workflow too. The panel is always
// there. Off the team there is no page.
func TestExportWithdrawnPanel(t *testing.T) {
	for name, c := range map[string]struct {
		setup func(*testing.T) *env
		user  string
	}{"standard": {setup, "alice"}, "simple": {setupSimple, "ben"}} {
		t.Run(name, func(t *testing.T) {
			e := c.setup(t)
			page := e.onExport(t, c.user)
			p := withdrawnPanel(t, page)
			wantAll(t, "the empty panel", p, `<h2>Withdrawn</h2><span class="mono selof" data-of="0">0 of 0</span>`)
			if checkEmptyRows(t, "Withdrawn", p) != 1 {
				t.Errorf("the empty panel:\n%s", p)
			}
			other := e.second(t, "alice")
			u := map[string]config.User{"alice": wAlice, "ben": wBen}[c.user]
			for _, w := range []struct {
				dir string
				as  store.WithdrawAs
			}{{e.second(t, "alice"), store.WithdrawAs{Type: "out_of_scope"}}, {other, store.WithdrawAs{Type: "duplicate", DuplicateOf: fdir}}} {
				if err := e.srv.Store.Withdraw("acme", w.dir, w.as, "x", u, nil); err != nil {
					t.Fatal(err)
				}
			}
			e.second(t, "alice") // F-004
			e.putWithdrawn(t, "F-004")
			b := e.onExport(t, c.user)
			p = withdrawnPanel(t, b)
			wantAll(t, "the panel", p, `data-of="3">0 of 3</span>`,
				`<th class="c-pick"><span class="sr">Pick</span></th><th class="c-fid">ID</th><th>Title</th><th class="c-state">Duplicate of</th><th class="c-sent">Type</th>`)
			inOrder(t, "the rows", lineBreakRe.ReplaceAllString(p, ""),
				`<td><input type="checkbox" name="withdrawn" value="F-002-xss" data-nav id="wd-F-002-xss" aria-label="F-002"></td><td class="fid"><label for="wd-F-002-xss">F-002</label></td>`+
					`<td class="title strong" title="XSS"><label for="wd-F-002-xss">XSS</label></td><td class="mono">F-001</td><td><span class="tag wtype">Duplicate</span></td>`,
				`id="wd-F-003-xss" aria-label="F-003">`, `<td class="mono">—</td><td><span class="tag wtype">Out of scope</span></td>`,
				`id="wd-F-004-xss" aria-label="F-004">`, `<td class="mono">—</td><td>—</td>`)
			if strings.Contains(p, "checked") || strings.Contains(p, "disabled") {
				t.Errorf("a withdrawn finding is ticked:\n%s", p)
			}
			if strings.Contains(b, `id="pick-F-002-xss"`) || strings.Index(b, "<h2>Findings</h2>") > strings.Index(b, "<h2>Withdrawn</h2>") {
				t.Error("a withdrawn finding is among the findings, or the panel is above them")
			}
		})
	}
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"})
	if rec := e.do(t, "pen2", "GET", "/e/acme/export", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("off the team: %d", rec.Code)
	}
}

// Both panels count their own boxes, whatever these are called, without the
// one in a head that ticks them all.
func TestPickCountOfEachPanel(t *testing.T) {
	js := setup(t).do(t, "dora", "GET", staticPrefix()+"/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", js, `panel.querySelectorAll('tbody input[type=checkbox]:checked').length`, `if (evt.target.type === 'checkbox') yarsPickCount(evt.target.closest('.pickpanel'));`)
}

// Of two withdrawn findings the one that is ticked is listed, in every document,
// and without a tick none is.
func TestAppendixOnlyTicked(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	one := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "duplicate", DuplicateOf: fdir})
	e.gone(t, "Open port", store.WithdrawAs{Type: "out_of_scope"})
	for name, x := range e.withdrawnDocs(t, one) {
		wantAll(t, name, x, ">Appendix A · Withdrawn findings</h1>", "<tr><td>Verbose banner</td><td>Duplicate</td><td>1</td></tr>")
		if strings.Contains(x, "Open port") {
			t.Errorf("%s lists a finding that was not ticked", name)
		}
	}
	for name, x := range e.withdrawnDocs(t) {
		if strings.Contains(x, "Verbose banner") || strings.Contains(x, "Open port") || strings.Contains(x, "Withdrawn findings") {
			t.Errorf("%s without a tick:\n%s", name, x)
		}
	}
}

// No document says why a finding was withdrawn, nor anything it holds but its
// title. The rows are in the order of the IDs, each once.
func TestAppendixHasNoReason(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	one := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "risk_accepted"})
	two := e.gone(t, "Open port", store.WithdrawAs{Type: "other"})
	for name, x := range e.withdrawnDocs(t, two, one, "F-003") {
		wantAll(t, name, x, "<tr><td>Verbose banner</td><td>Risk accepted</td><td>—</td></tr>\n<tr><td>Open port</td><td>Other</td><td>—</td></tr>\n</tbody>")
		if strings.Contains(x, goneMarker) || strings.Contains(x, "F-002") || strings.Contains(x, "F-003") {
			t.Errorf("%s says more than title, type and duplicate:\n%s", name, x)
		}
	}
}

// What was ticked is ticked again after a press, by the address or by the job,
// after a refused press and from the preview.
func TestAppendixTicksComeBack(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.secondComplete(t) // F-002, not ticked
	e.exporters(t, fakePandoc)
	wd := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "other"})
	e.gone(t, "Open port", store.WithdrawAs{Type: "other"})
	back := func(what, b string) {
		t.Helper()
		if p := withdrawnPanel(t, b); !strings.Contains(p, ">1 of 2</span>") || !strings.Contains(p, `id="wd-`+wd+`" checked`) || strings.Count(p, " checked") != 1 {
			t.Errorf("%s, the withdrawn:\n%s", what, p)
		}
		if p := between(b, "<h2>Findings</h2>", "</section>"); !strings.Contains(p, ">1 of 2</span>") || !strings.Contains(p, `id="pick-`+fdir+`" checked`) {
			t.Errorf("%s, the findings:\n%s", what, p)
		}
	}
	const both = "/e/acme/export?finding=" + fdir + "&withdrawn="
	rec := e.pressWith(t, "dora", "download", "pdf", wd)
	if to := rec.Header().Get("Location"); to != both+wd {
		t.Errorf("a press leads to %s", to)
	}
	back("after a press", e.follow(t, "dora", rec))
	e.jobEnded(t, "dora")

	// together they are too long for an address, either alone is not
	form := url.Values{"download": {"docx"}, "finding": slices.Repeat([]string{fdir}, 120), "withdrawn": slices.Repeat([]string{wd}, 120)}
	rec = e.do(t, "dora", "POST", "/e/acme/export", form, nil)
	if to := rec.Header().Get("Location"); !strings.HasPrefix(to, "/e/acme/export?job=") {
		t.Errorf("a press with many ticks leads to %.100s", to)
	}
	back("by the job", e.follow(t, "dora", rec))
	e.jobEnded(t, "dora")

	rec = e.pressWith(t, "dora", "dest", "nope", wd)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("an unknown destination: %d", rec.Code)
	}
	back("after a refused press", rec.Body.String())

	// the withdrawn alone are kept too, and are no report
	rec = e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {"pdf"}, "withdrawn": {wd}}, nil)
	if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, "select at least one finding") || !strings.Contains(b, `id="wd-`+wd+`" checked`) {
		t.Errorf("without a finding: %d", rec.Code)
	}
	b := e.do(t, "dora", "GET", "/e/acme/export?withdrawn="+wd, nil, nil).Body.String()
	if !strings.Contains(b, `id="wd-`+wd+`" checked`) || strings.Contains(b, `id="pick-`+fdir+`" checked`) {
		t.Error("an address with a withdrawn finding alone")
	}

	b = e.do(t, "dora", "GET", "/e/acme/export/preview?finding="+fdir+"&withdrawn="+wd, nil, nil).Body.String()
	wantAll(t, "the preview", b, `<input type="hidden" name="finding" value="`+fdir+`"><input type="hidden" name="withdrawn" value="`+wd+`">`,
		`href="/e/acme/export?finding=`+fdir+`&amp;withdrawn=`+wd+`">Send</a>`,
		`<a class="flush" href="#rp-appendix-a"><span class="mono tocn">A</span><span class="clip" title="Withdrawn findings">Withdrawn findings</span></a>`)
}

// Only a withdrawn finding of the engagement is listed.
func TestAppendixTakesWithdrawnOnly(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	draft := e.second(t, "alice")
	for d, why := range map[string]string{draft: "F-002 is draft", fdir: "F-001 is complete", "F-009-x": "unknown finding F-009-x"} {
		for _, id := range []string{"pdf", "zip", "full"} {
			if rec := e.pressWith(t, "dora", "download", id, d); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `<p class="alert" role="alert" title="`+why+`">`) {
				t.Errorf("%s with %s: %d", id, d, rec.Code)
			}
		}
		if rec := e.do(t, "dora", "GET", "/e/acme/export/preview?finding="+fdir+"&withdrawn="+d, nil, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), why) {
			t.Errorf("the preview with %s: %d", d, rec.Code)
		}
	}
	if e.history(t) != 0 || e.srv.exports.len() != 0 {
		t.Error("a refused press left something")
	}
}

// A job reads the withdrawn findings again when it leaves the queue: one that was
// restored meanwhile refuses it, and nothing is made, marked or recorded.
func TestPDFJobRechecksWithdrawn(t *testing.T) {
	for what, c := range map[string][2]string{"a PDF": {"download", "pdf"}, "a pandoc destination": {"dest", "docx"}} {
		t.Run(what, func(t *testing.T) {
			e := setupSerial(t)
			e.toComplete(t)
			e.exporters(t, fakePandoc)
			wd := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "other"})
			free := e.busyWorkers(t)
			if rec := e.pressWith(t, "dora", c[0], c[1], wd); rec.Code != http.StatusSeeOther {
				t.Fatalf("the press: %d", rec.Code)
			}
			time.Sleep(50 * time.Millisecond) // the job waits for a worker
			e.restore(t, wd)
			free()
			if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, ">failed</span>") || !strings.Contains(slot, "F-002 is draft") {
				t.Errorf("the slot:\n%s", slot)
			}
			if e.history(t) != 0 || e.status(t) != "complete" {
				t.Errorf("%d history rows, the finding is %s", e.history(t), e.status(t))
			}
			if recs := e.log.With("export job ended"); len(recs) != 1 || recs[0].Str("outcome") != "refused" {
				t.Errorf("the log: %v", recs)
			}
		})
	}
}

// A destination that turned into one without a place for them while the job
// waited refuses it: the ticks are not dropped in silence.
func TestAppendixJobDestinationChanged(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	wd := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "other"})
	free := e.busyWorkers(t)
	if rec := e.pressWith(t, "dora", "dest", "docx", wd); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
	time.Sleep(50 * time.Millisecond)
	e.scriptDest(t, "docx.yaml", "Dump")
	free()
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, "Dump takes no withdrawn findings") || e.history(t) != 0 {
		t.Errorf("%d history rows, the slot:\n%s", e.history(t), slot)
	}
}

// scriptDest makes file a destination that runs a script, called name.
func (e *env) scriptDest(t *testing.T, file, name string) {
	t.Helper()
	dir := e.srv.Export.Dir
	if err := os.WriteFile(filepath.Join(dir, "dump.sh"), []byte("#!/bin/sh\ncat\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte("name: "+name+"\ntype: script\nscript: dump.sh\nextension: json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Jira, a page pushed to Confluence and a script have no place for withdrawn
// findings: a press with one is refused whole, and nothing is sent or recorded.
func TestAppendixRefusedForServices(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, true)
	e.scriptDest(t, "dump.yaml", "Dump")
	base := strings.Replace(j.srv.URL, "127.0.0.1", "localhost", 1)
	if err := os.WriteFile(filepath.Join(e.srv.Export.Dir, "wiki.yaml"), []byte("name: Wiki\ntype: confluence\nconfluence: {base_url: "+base+", space: S, user_env: CONFLUENCE_U, token_env: CONFLUENCE_T}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.srv.Export.Getenv = func(k string) string { return "set" }
	var mu sync.Mutex
	var calls int
	inner := j.srv.Config.Handler
	j.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		inner.ServeHTTP(w, r)
	})
	wd := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "other"})
	for id, name := range map[string]string{"jira": "Jira", "wiki": "Wiki", "dump": "Dump"} {
		rec := e.pressWith(t, "dora", "dest", id, wd)
		why := name + " takes no withdrawn findings"
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `<p class="alert" role="alert" title="`+why+`">`+why+`</p>`) {
			t.Errorf("%s: %d", id, rec.Code)
		}
	}
	if calls != 0 || e.history(t) != 0 || e.status(t) != "complete" {
		t.Errorf("%d calls, %d history rows, the finding is %s", calls, e.history(t), e.status(t))
	}
	if rec := e.pressWith(t, "dora", "dest", "dump"); rec.Code != http.StatusSeeOther {
		t.Errorf("the script without one: %d", rec.Code)
	}
}

// A listed finding is not sent: it stays withdrawn, and neither the history nor
// the event names it. It may be a colleague's.
func TestExportWithdrawnNotMarked(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	ref, err := e.srv.Store.CreateFinding("acme", "Bob's banner", e.authorOf(wBob))
	if err != nil {
		t.Fatal(err)
	}
	if err := withdrawOther(e.srv.Store, ref.Dir, "x", wBob); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sent []store.Event
	e.srv.Store.OnEvent(func(ev store.Event) {
		if ev.Kind == store.EventExport {
			mu.Lock()
			sent = append(sent, ev)
			mu.Unlock()
		}
	})
	if x := e.madeWith(t, "alice", "dest", "docx", ref.Dir); !strings.Contains(x, "<td>Bob&#39;s banner</td>") {
		t.Errorf("the file:\n%s", x)
	}
	if e.status(t) != "reported" || e.statusOf(t, "acme", ref.Dir) != "withdrawn" {
		t.Errorf("F-001 is %s, the listed one %s", e.status(t), e.statusOf(t, "acme", ref.Dir))
	}
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 1 || strings.Contains(h[0].Findings, "F-002") || len(itemsOf(h[0])) != 1 {
		t.Errorf("history %+v", h)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || !slices.Equal(sent[0].Findings, []string{"F-001"}) {
		t.Errorf("events %+v", sent)
	}
}

// pressIssueWith issues the draft 0.1 of F-001 as dora, which lists the
// withdrawn findings in wd.
func (e *env) pressIssueWith(t *testing.T, wd ...string) {
	t.Helper()
	form := url.Values{"finding": {fdir}, "withdrawn": wd, "version": {"0.1 draft"}, "change": {issueNote}}
	if rec := e.do(t, "dora", "POST", issuePath, form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
}

// The Issue page keeps the ticked withdrawn findings and says how many they
// are, and the issued file lists them. The version's own findings do not count
// them.
func TestIssueHasTheAppendix(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	one, two := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "duplicate", DuplicateOf: fdir}), e.gone(t, "Open port", store.WithdrawAs{Type: "out_of_scope"})
	b := e.do(t, "dora", "GET", issuePath+"?finding="+fdir+"&withdrawn="+two+"&withdrawn="+one, nil, nil).Body.String()
	wantAll(t, "the Issue page", b, `<input type="hidden" name="finding" value="`+fdir+`"><input type="hidden" name="withdrawn" value="`+one+`"><input type="hidden" name="withdrawn" value="`+two+`">`,
		`href="/e/acme/export?finding=`+fdir+`&amp;withdrawn=`+one+`&amp;withdrawn=`+two+`">Cancel</a>`, `<span class="flabel">Withdrawn</span><span class="fvalue mono">2</span>`)
	e.pressIssueWith(t, one)
	e.jobEnded(t, "dora")
	row, file, err := e.srv.Store.IssueFile("acme", "0.1")
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "the issued file", string(file), ">Appendix A · Withdrawn findings</h1>", "<tr><td>Verbose banner</td><td>Duplicate</td><td>1</td></tr>\n</tbody>")
	if strings.Contains(string(file), "Open port") || strings.Contains(string(file), goneMarker) || row.Findings != `["F-001"]` {
		t.Errorf("version %+v of:\n%s", row, file)
	}
	if l, _ := e.srv.Store.DB().AuditLog(1); len(l) != 1 || l[0].Detail != "issue 0.1 draft, 1 findings, 1 withdrawn" {
		t.Errorf("activity %+v", l)
	}

	// a press that cannot be made draws the page again with them
	rec := e.do(t, "dora", "POST", issuePath, url.Values{"finding": {fdir}, "withdrawn": {two}, "version": {"0.1 draft"}, "change": {"x"}}, nil)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || !strings.Contains(b, `name="withdrawn" value="`+two+`"`) {
		t.Errorf("a refused press: %d", rec.Code)
	}
	draft := e.second(t, "alice")
	id := draft[:len("F-004")]
	if rec := e.do(t, "dora", "GET", issuePath+"?finding="+fdir+"&withdrawn="+draft, nil, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), id+" is draft") {
		t.Errorf("the page with a draft: %d", rec.Code)
	}
	rec = e.do(t, "dora", "POST", issuePath, url.Values{"finding": {fdir}, "withdrawn": {draft}, "version": {"0.2 draft"}, "change": {"x"}}, nil)
	if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, id+" is draft") || len(e.issuedOf(t, "acme")) != 1 {
		t.Errorf("a press with a draft: %d", rec.Code)
	}
}

// A listed finding that is changed while pandoc runs refuses the issue: the
// file's appendix is no longer right. Another reason is not in it.
func TestIssueRefusedWhenAWithdrawnRowChanges(t *testing.T) {
	const why = "the report changed while the file was made; issue again"
	was := store.WithdrawAs{Type: "out_of_scope"}
	run := func(t *testing.T, change func(e *env, dir string)) (*env, string) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		t.Cleanup(func() { e.openGate(t) })
		dir := e.gone(t, "Verbose banner", was)
		e.pressIssueWith(t, dir)
		e.pandocStarted(t)
		change(e, dir)
		e.openGate(t)
		return e, e.jobEnded(t, "dora")
	}
	again := func(t *testing.T, e *env, dir string, as store.WithdrawAs) {
		t.Helper()
		if err := e.srv.Store.Withdraw("acme", dir, as, "another reason", wAlice, nil); err != nil {
			t.Error(err)
		}
	}
	t.Run("restored", func(t *testing.T) {
		e, slot := run(t, func(e *env, dir string) { e.restore(t, dir) })
		e.notIssued(t, "acme", errors.New(slot), "F-002 is draft", true)
	})
	t.Run("another type", func(t *testing.T) {
		e, slot := run(t, func(e *env, dir string) {
			e.restore(t, dir)
			again(t, e, dir, store.WithdrawAs{Type: "risk_accepted"})
		})
		e.notIssued(t, "acme", errors.New(slot), why, true)
	})
	t.Run("another title", func(t *testing.T) {
		e, slot := run(t, func(e *env, dir string) {
			e.restore(t, dir)
			if err := e.srv.Store.UpdateTitle("acme", dir, "Loud banner", wAlice); err != nil {
				t.Error(err)
			}
			again(t, e, dir, was)
		})
		e.notIssued(t, "acme", errors.New(slot), why, true)
	})
	t.Run("another reason", func(t *testing.T) {
		e, slot := run(t, func(e *env, dir string) {
			e.restore(t, dir)
			again(t, e, dir, was)
		})
		if len(e.issuedOf(t, "acme")) != 1 {
			t.Errorf("not issued:\n%s", slot)
		}
	})
	t.Run("before the file is made", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, fakePandoc)
		dir := e.gone(t, "Verbose banner", was)
		free := e.busyWorkers(t)
		e.pressIssueWith(t, dir)
		time.Sleep(50 * time.Millisecond) // the job waits for a worker
		e.restore(t, dir)
		free()
		e.notIssued(t, "acme", errors.New(e.jobEnded(t, "dora")), "F-002 is draft", false)
	})
}

// Activity says how many were listed, when any were.
func TestExportActivityNamesWithdrawn(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	one, two := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "other"}), e.gone(t, "Open port", store.WithdrawAs{Type: "other"})
	last := func(want string) {
		t.Helper()
		if l, _ := e.srv.Store.DB().AuditLog(1); len(l) != 1 || l[0].Action != "export" || l[0].Detail != want {
			t.Errorf("activity %+v, want %s", l, want)
		}
	}
	e.pressWith(t, "dora", "download", "zip", one, two)
	last("zip, 1 findings, 2 withdrawn")
	e.pressWith(t, "dora", "download", "full", one)
	last("full, 1 findings, 1 withdrawn")
	e.madeWith(t, "dora", "download", "pdf", two)
	last("pdf, 1 findings, 1 withdrawn")
	e.madeWith(t, "dora", "dest", "docx", one, two)
	last("docx, 1 findings, 2 withdrawn")
	e.pressWith(t, "dora", "download", "zip")
	last("zip, 1 findings")
}

// A Retry sends the findings of the failed send, without its appendix.
func TestRetryHasNoAppendix(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	wd := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "other"})
	e.exporters(t, failThenGatedPandoc)
	e.openGate(t)
	if rec := e.pressWith(t, "dora", "dest", "docx", wd); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, ">failed</span>") {
		t.Fatalf("the first send:\n%s", slot)
	}
	e.pressRetry(t, "dora", "/e/acme/export/history/1/retry")
	x := e.do(t, "dora", "GET", jobDownload(t, e.jobEnded(t, "dora")), nil, nil).Body.String()
	if !strings.Contains(x, "SQL injection") || strings.Contains(x, "Verbose banner") {
		t.Errorf("the retried file:\n%s", x)
	}
}
