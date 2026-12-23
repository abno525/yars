package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// bulkWithdrawDlg is the bulk bar's Withdraw dialog.
func bulkWithdrawDlg(t *testing.T, bar string) string {
	t.Helper()
	d := between(bar, `<section class="bdlg" data-for="withdraw"`, "</section>")
	if d == "" {
		t.Fatalf("no Withdraw dialog:\n%s", bar)
	}
	return d
}

var bulkFieldRe = regexp.MustCompile(`<(?:select|textarea)[^>]*>`)

// fieldsOff wants n fields in the bar's closed dialogs, each disabled: a
// closed dialog sends nothing and holds no other action up.
func fieldsOff(t *testing.T, bar string, n int) {
	t.Helper()
	fields := bulkFieldRe.FindAllString(bar, -1)
	if len(fields) != n {
		t.Errorf("%d fields, want %d: %q", len(fields), n, fields)
	}
	for _, f := range fields {
		if !strings.Contains(f, " disabled") {
			t.Errorf("a closed dialog's field is on: %s", f)
		}
	}
}

// bulkReason is the reason of a bulk dialog, marked as on the finding's page.
const bulkReason = `<label><span>Reason <span class="req">Required</span></span><textarea name="reason" rows="3" maxlength="4000" required disabled></textarea></label>`

// Withdrawn has a dialog of its own, with the type and the finding a duplicate
// repeats, for whoever has the entry. The other finding is any of the
// engagement's, not only one on the page.
func TestBulkWithdrawDialog(t *testing.T) {
	e := setup(t)
	e.second(t, "alice")
	gone := e.second(t, "alice")
	if err := e.srv.Store.Withdraw("acme", gone, store.WithdrawAs{Type: "other"}, "x", wAlice, nil); err != nil {
		t.Fatal(err)
	}
	e.srv.pageSize = 1
	for _, u := range []string{"alice", "dora"} {
		b := e.do(t, u, "GET", "/e/acme", nil, nil).Body.String()
		if frow(b, "F-002-xss") != "" {
			t.Fatalf("%s: F-002 is on the first page", u)
		}
		bar := toolbarOf(b)
		if n := strings.Count(bar, `<section class="bdlg"`); n != 2 {
			t.Errorf("%s: %d dialogs", u, n)
		}
		fieldsOff(t, bar, 4) // two reasons, Type, Duplicate of
		if n := strings.Count(bar, bulkReason); n != 2 {
			t.Errorf("%s: %d reasons marked Required, want 2", u, n)
		}
		inOrder(t, u+"'s dialogs", bar, `id="bulk-reason-head"`, `value="return" data-bulk-go`, `data-for="withdraw"`)
		inOrder(t, u, bulkWithdrawDlg(t, bar), `aria-labelledby="bulk-withdraw-head" hidden>`, `<h2 id="bulk-withdraw-head" data-bulk-head>Withdraw 0 findings</h2>`,
			strings.Replace(typeSelect, " required>", " required disabled>", 1),
			`<select name="wdup" disabled>`+dupNone+`<option value="`+fdir+`">F-001 · SQL injection</option>`+dupXSS+`</select>`,
			bulkReason,
			`<button class="btn danger w112" name="action" value="withdraw" data-bulk-go aria-keyshortcuts="Control+Enter">Withdraw</button>`, "data-bulk-cancel>Cancel</button>")
	}
	bar := toolbarOf(e.do(t, "bob", "GET", "/e/acme", nil, nil).Body.String())
	if n := strings.Count(bar, `<section class="bdlg"`); n != 1 || strings.Contains(bar, "wtype") {
		t.Errorf("bob, who may not withdraw: %d dialogs\n%s", n, bar)
	}
	fieldsOff(t, bar, 1)
	// the focus starts at Type: Reason has no accent of its own until it is there
	wantAll(t, "style.css", stylesheet(t), ".bdlg .wtypes ~ label textarea:not(:focus) { border-color: var(--field-line); }")
}

// One type and one other finding for every ticked row. The other finding,
// ticked too, is skipped; a run without a right type moves nothing.
func TestBulkWithdrawType(t *testing.T) {
	e := setup(t)
	d2, d3 := e.second(t, "alice"), e.second(t, "alice")
	form := func(typ, dup string) url.Values {
		return url.Values{"action": {"withdraw"}, "id": {fdir, d2, d3}, "reason": {"the same form"}, "wtype": {typ}, "wdup": {dup}}
	}
	drafts := func(what string) {
		t.Helper()
		for _, d := range []string{fdir, d2, d3} {
			if s := e.statusOf(t, "acme", d); s != "draft" {
				t.Errorf("%s: %s is %s", what, d, s)
			}
		}
	}
	for _, c := range []struct{ typ, dup, want string }{
		{"", "", "a type is required to withdraw a finding"},
		{"zqmadeup", "", "unknown type; valid types: duplicate"},
		{"duplicate", "", "choose the finding this one duplicates"},
		{"other", d3, "only a duplicate names another finding"},
	} {
		if code, b := e.bulkPost(t, "alice", form(c.typ, c.dup)); code != http.StatusUnprocessableEntity || !strings.HasPrefix(b, c.want) {
			t.Errorf("%q %q: %d %s", c.typ, c.dup, code, b)
		}
		if rec := e.do(t, "alice", "POST", "/e/acme/bulk", form(c.typ, c.dup), nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%q %q, no htmx: %d", c.typ, c.dup, rec.Code)
		}
		drafts(c.want)
	}
	// a finding nobody has: each row says so
	if _, b := e.bulkPost(t, "alice", form("duplicate", "F-009-nowhere")); !strings.Contains(summaryOf(b), "0 moved") || strings.Count(b, `title="unknown finding to duplicate"`) != 3 {
		t.Errorf("an unknown target: %s", summaryOf(b))
	}
	drafts("an unknown target")

	// the target first: the run goes on after it
	f := form("duplicate", d3)
	f["id"] = []string{d3, fdir, d2}
	_, b := e.bulkPost(t, "alice", f)
	if s := summaryOf(b); !strings.Contains(s, "2 moved") || !strings.Contains(s, "1 skipped") || !strings.Contains(frow(b, d3), `title="a finding is not a duplicate of itself"`) {
		t.Fatalf("summary %s\n%s", s, frow(b, d3))
	}
	for _, d := range []string{fdir, d2} {
		ref, err := e.srv.Store.Finding("acme", d)
		if err != nil {
			t.Fatal(err)
		}
		if w := ref.F.Meta.Withdrawn; w == nil || w.Type != "duplicate" || w.DuplicateOf != "F-003" || w.Reason != "the same form" {
			t.Errorf("%s: %+v", d, w)
		}
		if !strings.Contains(frow(b, d), `<span class="tag wtype">Duplicate</span>`) {
			t.Errorf("%s's row has no type:\n%s", d, frow(b, d))
		}
	}
	if s := e.statusOf(t, "acme", d3); s != "draft" {
		t.Errorf("the target is %s", s)
	}

	// withdrawn since the dialog was drawn: every row says so
	d4, d5 := e.second(t, "alice"), e.second(t, "alice")
	f = form("duplicate", d2)
	f["id"] = []string{d4, d5}
	if _, b = e.bulkPost(t, "alice", f); !strings.Contains(summaryOf(b), "0 moved") || strings.Count(b, `title="F-002 is withdrawn"`) != 2 {
		t.Errorf("a withdrawn target: %s", summaryOf(b))
	}
}

// The inbox spans engagements, a duplicate does not: the type cannot be picked
// there, and is refused when it is posted. Every other type can.
func TestInboxBulkWithdrawNoDuplicate(t *testing.T) {
	e := setup(t)
	d2 := e.second(t, "alice")
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, wDora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	there, err := e.srv.Store.CreateFinding("beta", "There", wDora.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	bar := between(e.do(t, "dora", "GET", "/inbox", nil, nil).Body.String(), `class="fbulk"`, `<section class="q q-`)
	fieldsOff(t, bar, 4)
	inOrder(t, "the inbox's dialog", bulkWithdrawDlg(t, bar), `<option value="duplicate" disabled>Duplicate</option><option value="false_positive">`,
		`<select name="wdup" disabled>`+dupNone+`</select>`)

	form := url.Values{"action": {"withdraw"}, "id": {"acme/" + fdir, "beta/" + there.Dir}, "reason": {"x"}, "wtype": {" duplicate"}, "wdup": {d2}}
	rec := e.do(t, "dora", "POST", "/inbox/bulk", form, hxReq)
	if rec.Code != http.StatusUnprocessableEntity || !strings.HasPrefix(rec.Body.String(), "withdraw duplicates from the engagement's findings list") {
		t.Errorf("a posted duplicate: %d %s", rec.Code, rec.Body.String())
	}
	if e.status(t) != "draft" || e.statusOf(t, "beta", there.Dir) != "draft" {
		t.Errorf("moved: %s %s", e.status(t), e.statusOf(t, "beta", there.Dir))
	}
	form["wtype"], form["wdup"] = []string{"out_of_scope"}, nil
	e.do(t, "dora", "POST", "/inbox/bulk", form, hxReq)
	if e.status(t) != workflow.Withdrawn || e.statusOf(t, "beta", there.Dir) != workflow.Withdrawn || e.withdrawn(t).Type != "out_of_scope" {
		t.Errorf("out of scope: %s %s", e.status(t), e.statusOf(t, "beta", there.Dir))
	}
}

func TestBulkWithdrawSimple(t *testing.T) {
	e := setupSimple(t)
	bar := toolbarOf(e.do(t, "anna", "GET", "/e/acme", nil, nil).Body.String())
	fieldsOff(t, bar, 4)
	inOrder(t, "the simple bar", bar, `data-act="withdraw" disabled>Withdrawn</button>`, `<section class="bdlg" role="dialog"`,
		`<button class="btn secondary w112" name="action" value="reopen" data-bulk-go`, `<section class="bdlg" data-for="withdraw"`, `value="withdraw" data-bulk-go`)
	e.bulkPost(t, "anna", url.Values{"action": {"withdraw"}, "id": {fdir}, "reason": {"x"}, "wtype": {"risk_accepted"}})
	if w := e.withdrawn(t); w.Type != "risk_accepted" {
		t.Errorf("%+v", w)
	}
}

// Each entry opens its own dialog and closes the other: only the open one's
// fields are on, and Withdraw starts at its type.
func TestBulkWithdrawScript(t *testing.T) {
	js := setup(t).appJS(t)
	inOrder(t, "yarsBulkDlg", jsFunc(t, js, "function yarsBulkDlg(form, act)", "\n}\n"), "'.bdlg:not([hidden])'", `'.bdlg[data-for="' + act + '"]'`, "'.bdlg:not([data-for])'")
	inOrder(t, "yarsBulkReason", jsFunc(t, js, "function yarsBulkReason(form, item)", "\n}\n"),
		"yarsBulkDlg(form, '')", "open.hidden = true;", "'select, textarea'", "f.disabled = true;", "if (!item) return;",
		"yarsBulkDlg(form, item.getAttribute('data-act'))", "dlg.hidden = false;", "yarsBulkHead(form);", "f.disabled = false;", "yarsDupField(type);", ".focus();")
	wantAll(t, "yarsBulkHead", jsFunc(t, js, "function yarsBulkHead(form)", "\n}\n"), "yarsBulkDlg(form, '')")
	wantAll(t, "yarsBulkSync", jsFunc(t, js, "function yarsBulkSync(form)", "\n}\n"), "if (yarsBulkDlg(form, '')) {")
}
