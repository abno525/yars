package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

func (e *env) orderFile() string {
	return filepath.Join(e.dir, "engagements", "acme", "report", "order.yaml")
}

// writeOrder writes the order file as somebody on the server could.
func (e *env) writeOrder(t *testing.T, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.orderFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.orderFile(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	orderPath  = "/e/acme/report/order"
	reportPath = "/e/acme/report"
)

// orderPanel is the Order of findings panel in b, "" without one.
func orderPanel(b string) string {
	return regexp.MustCompile(`(?s)<section class="panel compact orderpanel" id="order">.*?</section>`).FindString(b)
}

// orderIDs are the findings the panel p sends, top to bottom.
func orderIDs(p string) (ids []string) {
	for _, m := range regexp.MustCompile(`<input type="hidden" name="finding" value="([^"]*)">`).FindAllStringSubmatch(p, -1) {
		ids = append(ids, m[1])
	}
	return ids
}

// orderState is the panel's state line, and whether it is an error.
func orderState(t *testing.T, p string) (string, bool) {
	t.Helper()
	m := regexp.MustCompile(`<span class="pstate( error)?" data-pstate title="([^"]*)">([^<]*)</span>`).FindStringSubmatch(p)
	if m == nil || m[2] != m[3] {
		t.Fatalf("no state in:\n%s", p)
	}
	return m[3], m[1] != ""
}

// saveOrder posts the panel's form as user and returns the panel.
func (e *env) saveOrder(t *testing.T, user string, code int, op, base string, ids ...string) string {
	t.Helper()
	rec := e.do(t, user, "POST", orderPath, url.Values{"op": {op}, "base": {base}, "finding": ids}, map[string]string{"HX-Request": "true"})
	if rec.Code != code {
		t.Fatalf("%s of %q by %s: %d, want %d\n%s", op, ids, user, rec.Code, code, rec.Body.String())
	}
	return rec.Body.String()
}

// orderFindings adds F-002 (critical) and F-003 (withdrawn) to F-001 (no
// severity), and F-004 (low).
func (e *env) orderFindings(t *testing.T) {
	t.Helper()
	st := e.srv.Store
	for _, f := range [][2]string{{"Open <admin> page", "critical"}, {"Not one", "high"}, {"Missing HSTS", "low"}} {
		ref, err := st.CreateFinding("acme", f[0], e.authorOf(wAlice))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateSeverity("acme", ref.Dir, f[1], "", wAlice); err != nil {
			t.Fatal(err)
		}
		if f[0] == "Not one" {
			if err := withdrawOther(st, ref.Dir, "a duplicate", wAlice); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// The Report tab has the findings in the report's order, all but the withdrawn
// ones, each with its buttons.
func TestReportOrderPanel(t *testing.T) {
	e := setup(t)
	page := func(user string) string {
		t.Helper()
		b := e.do(t, user, "GET", reportPath, nil, nil).Body.String()
		noInline(t, "the Report tab", b)
		p := orderPanel(b)
		if p == "" {
			t.Fatalf("no panel:\n%s", b)
		}
		// flush: archived, the table is the panel's own child, which would
		// give it a margin that it has not got in the form
		wantAll(t, "the table", p, `<table class="table stable flush ordert">`)
		return p
	}
	e.orderFindings(t)
	p := page("alice")
	if got := orderIDs(p); !slices.Equal(got, []string{"F-002", "F-004", "F-001"}) {
		t.Errorf("by severity: %v", got)
	}
	none := store.BodyHash("")
	wantAll(t, "the panel", p, "<h2>Order of findings</h2>",
		`<form class="flush" hx-post="`+orderPath+`" hx-target="#order" hx-swap="outerHTML" data-guard data-nodraft data-order>`,
		`<input type="hidden" name="base" value="`+none+`">`,
		`title="Open &lt;admin&gt; page">Open &lt;admin&gt; page</td>`, `<span class="tag sev-critical">critical</span>`,
		`<button type="button" class="btn ghost sm icon" data-order-move="-1" aria-label="Move F-002 up" disabled>↑</button><button type="button" class="btn ghost sm icon" data-order-move="1" aria-label="Move F-002 down">↓</button>`,
		`aria-label="Move F-004 up">↑</button>`, `aria-label="Move F-004 down">↓</button>`,
		`aria-label="Move F-001 up">↑</button>`, `aria-label="Move F-001 down" disabled>↓</button>`,
		`<button class="btn secondary sm w96" name="op" value="reset" disabled>Reset</button>`, `<button class="btn save sm w96" name="op" value="save" aria-keyshortcuts="Control+S">Save</button>`)
	if s, bad := orderState(t, p); s != "" || bad || strings.Contains(p, "data-unsaved") {
		t.Errorf("a fresh panel says %q", s)
	}

	if err := e.srv.Store.SetReportOrder("acme", []string{"F-001", "F-003", "F-002"}, none, wAlice); err != nil {
		t.Fatal(err)
	}
	p = page("bob")
	if got := orderIDs(p); !slices.Equal(got, []string{"F-001", "F-002", "F-004"}) {
		t.Errorf("the team's order: %v", got)
	}
	wantAll(t, "a saved order", p, `value="reset">Reset</button>`)

	// a file that does not parse: by severity, with its problem; Save and
	// Reset repair it
	e.writeOrder(t, "findings: F-001\n")
	p = page("alice")
	if got := orderIDs(p); !slices.Equal(got, []string{"F-002", "F-004", "F-001"}) {
		t.Errorf("a broken file: %v", got)
	}
	if s, bad := orderState(t, p); s != "findings is not a list" || !bad {
		t.Errorf("a broken file says %q", s)
	}
	wantAll(t, "a broken file", p, `value="reset">Reset</button>`, `value="save" aria-keyshortcuts="Control+S">Save</button>`)

	// archived: the same rows without the buttons, which nobody has; the
	// problem of the file still shows
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	p = page("dora")
	if strings.Contains(p, "<form") || strings.Contains(p, "<button") || strings.Contains(p, "<input") {
		t.Errorf("archived, it can be changed:\n%s", p)
	}
	wantAll(t, "archived", p, `<span class="lock" title="Locked"`, `<td class="fid">F-002</td>`)
	if got := headsOf(t, "archived", p); !slices.Equal(got, []string{"ID", "Title", "Severity"}) {
		t.Errorf("archived: %q", got)
	}
	styleSheet(t).want(t, ".ordert th.c-osev:last-child", "width: 112px") // off the panel's edge
	if s, bad := orderState(t, p); s != "findings is not a list" || !bad {
		t.Errorf("archived, a broken file says %q", s)
	}
	if err := os.Remove(e.orderFile()); err != nil {
		t.Fatal(err)
	}
	if p = page("dora"); strings.Contains(p, "pfoot") || strings.Contains(p, "slot w96") {
		t.Errorf("archived, it ends in an empty bar:\n%s", p)
	}
}

// An engagement without a finding has the panel with one empty row.
func TestReportOrderPanelEmpty(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "bare", Name: "Bare"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	p := orderPanel(e.do(t, "dora", "GET", "/e/bare/report", nil, nil).Body.String())
	wantAll(t, "the empty panel", p, `<tr class="emptyrow"><td colspan="4">—</td></tr>`, `value="reset" disabled>Reset</button>`, `value="save" aria-keyshortcuts="Control+S" disabled>Save</button>`)
}

// Anyone on the team saves the order and resets it. A save made over an order
// somebody else changed is refused and shows theirs.
func TestReportOrderSave(t *testing.T) {
	e := setup(t)
	e.orderFindings(t)
	none := store.BodyHash("")
	p := e.saveOrder(t, "alice", http.StatusOK, "save", none, "F-001", "F-099", "F-004", "F-002") // F-099 was deleted meanwhile
	want := []string{"F-001", "F-004", "F-002"}
	if got := orderIDs(orderPanel(p)); !slices.Equal(got, want) || orderPanel(p) != strings.TrimSpace(p) {
		t.Errorf("the answer has %v:\n%s", got, p)
	}
	if s, bad := orderState(t, p); s != "" || bad || strings.Contains(p, "data-unsaved") {
		t.Errorf("a saved order says %q", s)
	}
	if got := e.lastCommit(t); got != "alice|report: order of findings" {
		t.Errorf("commit %q", got)
	}
	ids, base, err := e.srv.Store.ReportOrder("acme")
	if err != nil || !slices.Equal(ids, want) || valueOf(p, "base") != base {
		t.Errorf("stored %v %v, base %s, want %s", ids, err, valueOf(p, "base"), base)
	}

	p = e.saveOrder(t, "bob", http.StatusConflict, "save", none, "F-002", "F-004", "F-001")
	if s, bad := orderState(t, p); s != "The order changed since you read it" || !bad || strings.Contains(p, "data-unsaved") || valueOf(p, "base") != base || !slices.Equal(orderIDs(p), want) {
		t.Errorf("a stale save says %q:\n%s", s, p)
	}
	p = e.saveOrder(t, "bob", http.StatusConflict, "reset", none)
	if s, _ := orderState(t, p); s != "The order changed since you read it" {
		t.Errorf("a stale reset says %q", s)
	}
	for _, c := range []struct {
		op, says string
		ids      []string
	}{{"save", "F-001 is there twice", []string{"F-001", "F-001"}}, {"save", "no finding", nil}, {"save", "no finding", []string{"../x"}}, {"sort", "unknown op", want}} {
		p = e.saveOrder(t, "alice", http.StatusBadRequest, c.op, base, c.ids...)
		if s, bad := orderState(t, p); s != c.says || !bad || !slices.Equal(orderIDs(p), want) {
			t.Errorf("%s of %q says %q:\n%s", c.op, c.ids, s, p)
		}
	}
	if got, b, _ := e.srv.Store.ReportOrder("acme"); !slices.Equal(got, want) || b != base {
		t.Errorf("a refused save changed the order: %v", got)
	}

	p = e.saveOrder(t, "bob", http.StatusOK, "reset", base)
	if got := orderIDs(p); !slices.Equal(got, []string{"F-002", "F-004", "F-001"}) {
		t.Errorf("after the reset %v", got)
	}
	if _, err := os.Stat(e.orderFile()); !os.IsNotExist(err) {
		t.Errorf("the reset left the file: %v", err)
	}

	// Save over a file that does not parse repairs it
	e.writeOrder(t, "findings: F-001\n")
	e.saveOrder(t, "alice", http.StatusOK, "save", store.BodyHash("findings: F-001\n"), want...)
	if got, _, err := e.srv.Store.ReportOrder("acme"); err != nil || !slices.Equal(got, want) {
		t.Errorf("repaired to %v %v", got, err)
	}

	if err := e.srv.Store.RemoveMember("acme", "bob", wDora); err != nil {
		t.Fatal(err)
	}
	e.saveOrder(t, "bob", http.StatusNotFound, "save", base, want...)
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	_, base, _ = e.srv.Store.ReportOrder("acme")
	e.saveOrder(t, "alice", http.StatusForbidden, "save", base, "F-001", "F-002", "F-004")
	e.saveOrder(t, "dora", http.StatusForbidden, "reset", base)
}

// The panel's buttons move their row and mark the order as unsaved, with the
// focus kept in the row. Such an order is never a draft (TestNoDraftForms). A
// pin: no click is run here.
func TestReportOrderScript(t *testing.T) {
	js := script(t, "app.js")
	wantAll(t, "the buttons", jsFunc(t, js, "function yarsOrderStep(row, up)", "\n}\n"),
		"var next = up ? row.previousElementSibling : row.nextElementSibling;",
		// the answer on its way draws the panel anew, without the move
		"if (!next || yarsOrderSent(row)) return;",
		// the neighbour goes round the row, which keeps the focus
		"row.parentNode.insertBefore(next, up ? row.nextElementSibling : row);",
		"yarsOrderMoved(row);")
	wantAll(t, "a save on its way", js, "function yarsOrderSent(row) { return row.closest('form').classList.contains('htmx-request'); }")
	wantAll(t, "a move", jsFunc(t, js, "function yarsOrderMoved(row)", "\n}\n"),
		"b[0].disabled = i === 0;", "b[1].disabled = i === rows.length - 1;",
		"form.setAttribute('data-unsaved', '');", "st.textContent = st.title = 'Unsaved';", "st.classList.remove('error');")
}

// A row is dragged by its ID, with a line where it will land, and moved with
// Alt+Up and Alt+Down from its buttons. The shortcut list names the keys where
// there is an order to change. A pin: no key is pressed here.
func TestReportOrderDragAndKeys(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", js,
		"var grip = evt.button === 0 && evt.target.closest && evt.target.closest('[data-order-grip]');",
		"grip.setPointerCapture(evt.pointerId);",
		"document.addEventListener('pointercancel', yarsOrderDrop);",
		"if (yarsKeysOff() || !evt.altKey || evt.ctrlKey || evt.metaKey || evt.shiftKey || (evt.key !== 'ArrowUp' && evt.key !== 'ArrowDown')) return;")
	// an own place is no move; the line goes in every case
	wantAll(t, "the drop", jsFunc(t, js, "function yarsOrderDrop(evt)", "\n}\n"),
		"yarsOrderLine(null);", "if (evt.type !== 'pointerup' || !d.over || !d.row.isConnected || yarsOrderSent(d.row)) return;", "yarsOrderMoved(d.row);")
	css := styleSheet(t)
	css.want(t, ".ordert tr.dropabove td", "box-shadow: inset 0 2px 0 var(--accent)")
	css.want(t, ".ordert tr.dropbelow td", "box-shadow: inset 0 -2px 0 var(--accent)")
	d := between(e.do(t, "alice", "GET", reportPath, nil, nil).Body.String(), `data-keys-group="eng"`, "</section>")
	wantAll(t, "the shortcut list", d, `<div class="krow" data-keys-if="form[data-order] [data-order-row]"><dt><kbd>Alt+↑</kbd><kbd>Alt+↓</kbd></dt><dd>Move the finding</dd></div>`)
}

func TestReportOrderSimple(t *testing.T) {
	e := setupSimple(t)
	e.saveOrder(t, "ben", http.StatusOK, "save", store.BodyHash(""), "F-001")
	if got := e.lastCommit(t); got != "ben|report: order of findings" {
		t.Errorf("commit %q", got)
	}
}

// The preview has its findings and its contents in the team's order. A file
// that does not parse gives the severity order, with one log line for each
// report made of several findings.
func TestExportOrder(t *testing.T) {
	const line = "export: the order of the findings is not read"
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	toc := func(want ...string) {
		t.Helper()
		rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir+"&finding="+f2, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("preview: %d", rec.Code)
		}
		var got []string
		for _, m := range regexp.MustCompile(`href="#rp-(F-\d+)"`).FindAllStringSubmatch(rec.Body.String(), -1) {
			got = append(got, m[1])
		}
		if !slices.Equal(got, slices.Repeat(want, 2)) { // the page's and the report's own
			t.Errorf("contents %v, want %v twice", got, want)
		}
	}
	toc("F-001", "F-002")
	_, base, _ := e.srv.Store.ReportOrder("acme")
	if err := e.srv.Store.SetReportOrder("acme", []string{"F-002", "F-001"}, base, wAlice); err != nil {
		t.Fatal(err)
	}
	toc("F-002", "F-001")
	if n := len(e.log.With(line)); n != 0 {
		t.Errorf("an order that is read is logged:\n%s", e.log.Text())
	}

	e.writeOrder(t, "findings: F-001\n")
	toc("F-001", "F-002")
	for i, dirs := range [][]string{{fdir, f2}, {fdir}} { // of one finding there is no order
		want := http.StatusOK
		if len(dirs) > 1 {
			want = http.StatusInternalServerError // TestFilesRefusedWithoutAPart
		}
		if rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"zip"}, "finding": dirs}, nil); rec.Code != want {
			t.Fatalf("ZIP: %d, want %d", rec.Code, want)
		}
		if recs := e.log.With(line); len(recs) != 2 || recs[1].Str("eng") != "acme" || recs[1].Str("err") != "findings is not a list" {
			t.Errorf("after ZIP %d:\n%s", i+1, e.log.Text())
		}
	}
}

// A send of several findings to a service makes one issue of each. It logs
// nothing about an order that cannot be read: not a line for each finding.
func TestSendLogsNoOrder(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, false)
	e.writeOrder(t, "findings: F-001\n")
	e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir, f2}}, nil))
	if !slices.Equal(j.writes, []string{"POST", "POST"}) {
		t.Errorf("sent %v", j.writes)
	}
	if recs := e.log.With("export: the order of the findings is not read"); len(recs) != 0 {
		t.Errorf("a send to a service logs the order:\n%s", e.log.Text())
	}
}

// What is sent as the report is never in another order than the team's.
func TestIssueRefusedWithoutItsOrder(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.writeOrder(t, "findings: F-001\n")
	_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "the order of the findings cannot be read", false)
	if got := jobOutcome(err); got != "refused" {
		t.Errorf("the log says %s", got)
	}
	if err := os.Remove(e.orderFile()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir); err != nil {
		t.Errorf("without the file: %v", err)
	}
	if strings.Contains(e.log.Text(), "findings is not a list") {
		t.Errorf("one finding has no order to log:\n%s", e.log.Text())
	}
}
