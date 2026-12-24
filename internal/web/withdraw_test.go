package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

const (
	typeSelect = `<select name="wtype" required><option value="">—</option>` +
		`<option value="duplicate">Duplicate</option><option value="false_positive">False positive</option>` +
		`<option value="out_of_scope">Out of scope</option><option value="risk_accepted">Risk accepted</option>` +
		`<option value="not_reproducible">Not reproducible</option><option value="other">Other</option></select>`
	dupNone = `<option value="">—</option>`
	dupXSS  = `<option value="F-002-xss">F-002 · XSS</option>`
)

// withdrawOther withdraws one of acme's findings with the type Other.
func withdrawOther(st *store.Store, dir, reason string, u config.User) error {
	return st.Withdraw("acme", dir, store.WithdrawAs{Type: "other"}, reason, u, nil)
}

// withdrawPanel is the Withdraw form of a finding page or bar.
func withdrawPanel(t *testing.T, b string) string {
	t.Helper()
	p := between(wfSection(t, b), `class="wfpanel withdraw"`, "</form>")
	if p == "" {
		t.Fatalf("no Withdraw panel:\n%s", wfSection(t, b))
	}
	return p
}

// withdrawn is what the store keeps of F-001's withdrawal.
func (e *env) withdrawn(t *testing.T) finding.Withdrawal {
	t.Helper()
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	if ref.F.Meta.Withdrawn == nil {
		t.Fatalf("not withdrawn: %s", ref.F.Meta.Status)
	}
	return *ref.F.Meta.Withdrawn
}

// Type and Duplicate of stand above Reason in every status, in one order, and
// are always drawn: Duplicate of waits, disabled, for the type Duplicate. It
// lists the findings one may name, by ID. No other reason panel has them.
func TestWithdrawPanelFieldsFixed(t *testing.T) {
	e := setup(t)
	e.second(t, "alice")
	gone := e.second(t, "alice")
	if err := withdrawOther(e.srv.Store, gone, "dup", wAlice); err != nil {
		t.Fatal(err)
	}
	check := func(state, user string) {
		t.Helper()
		b := e.do(t, user, "GET", fshort, nil, nil).Body.String()
		inOrder(t, state, withdrawPanel(t, b), `<div class="rgrid wtypes">`, typeSelect,
			`<select name="wdup" disabled>`+dupNone+dupXSS+`</select>`, `<textarea name="reason" required`)
		wf := wfSection(t, b)
		if strings.Count(wf, `name="wtype"`) != 1 || strings.Count(wf, `name="wdup"`) != 1 {
			t.Errorf("%s: another panel has the fields:\n%s", state, wf)
		}
	}
	check("draft", "alice")
	e.toVerification(t)
	check("verification", "alice")
	check("verification", "dora") // with a Return panel
	st := e.srv.Store
	for _, x := range []struct {
		act workflow.Action
		u   config.User
	}{{workflow.Clear, wBob}, {workflow.Approve, wDora}} {
		if err := st.Transition("acme", fdir, x.act, "", x.u); err != nil {
			t.Fatal(err)
		}
	}
	check("complete", "dora") // with a Revert panel
	// who may not withdraw has no fields
	if b := e.do(t, "bob", "GET", fshort, nil, nil).Body.String(); strings.Contains(b, `name="wtype"`) || strings.Contains(b, "F-002 · XSS") {
		t.Error("a reviewer has the fields")
	}
	css := styleSheet(t)
	css.want(t, ".wfpanel .wtypes", "padding: 20px 20px 0")
	css.want(t, ".tag.wtype", "width: 152px")
}

func TestWithdrawWithTypeWeb(t *testing.T) {
	e := setup(t)
	e.second(t, "alice")
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, wDora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	there, err := e.srv.Store.CreateFinding("beta", "Only there", wDora.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	// a finding of another engagement and one nobody has: one answer
	for _, dup := range []string{there.Dir, "F-009-nowhere"} {
		b := e.denied(t, "alice", fshort+"/action/withdraw", url.Values{"reason": {"x"}, "wtype": {"duplicate"}, "wdup": {dup}})
		if !strings.Contains(b, "unknown finding to duplicate") || strings.Contains(b, "Only there") || e.status(t) != "draft" {
			t.Errorf("%s: %s", dup, wfSection(t, b))
		}
	}
	rec := e.do(t, "alice", "POST", fshort+"/action/withdraw", url.Values{"reason": {"the same form"}, "wtype": {"duplicate"}, "wdup": {"F-002-xss"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("code %d", rec.Code)
	}
	if w := e.withdrawn(t); w.Type != "duplicate" || w.DuplicateOf != "F-002" || w.Reason != "the same form" || w.By != "alice" {
		t.Fatalf("%+v", w)
	}
}

// A refused Withdraw comes back open with the type, the other finding and the
// reason. What the form does not offer is not given back.
func TestWithdrawDenialKeepsType(t *testing.T) {
	e := setup(t)
	other := e.second(t, "alice")
	post := func(kv ...string) string {
		t.Helper()
		form := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			form.Set(kv[i], kv[i+1])
		}
		b := e.denied(t, "alice", fshort+"/action/withdraw", form)
		if e.status(t) != "draft" {
			t.Fatalf("%v: withdrawn", form)
		}
		return b
	}
	const dupPicked = `<option value="duplicate" selected>Duplicate</option>`

	b := post("reason", " ", "wtype", "duplicate", "wdup", other)
	p := withdrawPanel(t, b)
	if !strings.Contains(b, "a reason is required to withdraw a finding") || !strings.Contains(p, `id="wf-withdraw-reason">`) || !strings.Contains(p, dupPicked) ||
		!strings.Contains(p, `<select name="wdup" required>`+dupNone+`<option value="F-002-xss" selected>F-002 · XSS</option></select>`) {
		t.Errorf("a blank reason:\n%s", p)
	}

	b = post("reason", "why", "wtype", "zqmadeup")
	if !strings.Contains(b, "unknown type; valid types: duplicate") || strings.Contains(b, "zqmadeup") || !strings.Contains(withdrawPanel(t, b), typeSelect) ||
		!strings.Contains(withdrawPanel(t, b), ">why</textarea>") {
		t.Errorf("a made-up type:\n%s", withdrawPanel(t, b))
	}
	long := strings.Repeat("z", 300)
	if b = post("reason", "why", "wtype", "duplicate", "wdup", long); !strings.Contains(b, "unknown finding to duplicate") || strings.Contains(b, long) {
		t.Errorf("a target of 300 characters:\n%s", withdrawPanel(t, b))
	}
	if b = post("reason", "why", "wtype", "", "wdup", ""); !strings.Contains(b, "a type is required to withdraw a finding") {
		t.Errorf("no type:\n%s", withdrawPanel(t, b))
	}

	// withdrawn since the page was read: no longer in the list, and not drawn
	if err := withdrawOther(e.srv.Store, other, "x", wAlice); err != nil {
		t.Fatal(err)
	}
	b = post("reason", "why", "wtype", "duplicate", "wdup", other)
	p = withdrawPanel(t, b)
	if !strings.Contains(b, "F-002 is withdrawn") || !strings.Contains(p, dupPicked) || !strings.Contains(p, `<select name="wdup" required>`+dupNone+`</select>`) || !strings.Contains(p, ">why</textarea>") {
		t.Errorf("a withdrawn target:\n%s", p)
	}
	// the next visit is the plain page
	p = withdrawPanel(t, e.do(t, "alice", "GET", fshort, nil, nil).Body.String())
	if !strings.Contains(p, `id="wf-withdraw-reason" hidden>`) || !strings.Contains(p, typeSelect) || !strings.Contains(p, `<select name="wdup" disabled>`) {
		t.Errorf("the next visit:\n%s", p)
	}
}

// The banner has the type and, for a duplicate, the other finding's link,
// also once that one is withdrawn. A finding that is gone is plain text.
func TestBannerDuplicateLink(t *testing.T) {
	e := setup(t)
	other := e.second(t, "alice")
	st := e.srv.Store
	if err := st.Withdraw("acme", fdir, store.WithdrawAs{Type: "duplicate", DuplicateOf: other}, "the same form", wAlice, nil); err != nil {
		t.Fatal(err)
	}
	banner := func() string {
		t.Helper()
		return between(wfSection(t, e.do(t, "alice", "GET", fshort, nil, nil).Body.String()), `<div class="wfbanner withdrawn" role="status">`, "</p>")
	}
	const link = `<strong>Withdrawn by alice</strong><span class="tag wtype">Duplicate</span><a class="idchip" href="/e/acme/f/002">F-002</a></div>`
	if b := banner(); !strings.Contains(b, link) || !strings.Contains(b, `<p class="text">the same form`) {
		t.Errorf("banner: %s", b)
	}
	if err := withdrawOther(st, other, "x", wAlice); err != nil {
		t.Fatal(err)
	}
	if b := banner(); !strings.Contains(b, link) {
		t.Errorf("a withdrawn target: %s", b)
	}
	put := func(typ, dup string) {
		t.Helper()
		err := st.DB().TxFor("acme", func(tx *db.Tx) error {
			return tx.PutState("acme", "F-001", db.State{Status: workflow.Withdrawn, WithdrawnBy: "alice", WithdrawnReason: "old", WithdrawnType: typ, WithdrawnDup: dup})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	put("duplicate", "F-009")
	if b := banner(); !strings.Contains(b, `<span class="idchip">F-009</span>`) || strings.Contains(b, "<a ") {
		t.Errorf("an unknown target: %s", b)
	}
	put("not_reproducible", "")
	if b := banner(); !strings.Contains(b, `<span class="tag wtype">Not reproducible</span></div>`) || strings.Contains(b, "idchip") {
		t.Errorf("another type: %s", b)
	}
	put("", "")
	if b := banner(); b != `<div class="wfbanner withdrawn" role="status"><strong>Withdrawn by alice</strong><p class="text">old` {
		t.Errorf("without a type: %s", b)
	}
}

// A duplicate made by hand opens its own page: only a merge leads on.
func TestHandMadeDuplicateDoesNotRedirect(t *testing.T) {
	e := setup(t)
	other := e.second(t, "alice")
	if err := e.srv.Store.Withdraw("acme", fdir, store.WithdrawAs{Type: "duplicate", DuplicateOf: other}, "merged into F-002", wAlice, nil); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "GET", fshort, nil, asPage); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Withdrawn by alice") {
		t.Fatalf("%d to %q", rec.Code, rec.Header().Get("Location"))
	}
	m := setup(t)
	m.mergeFirst(t)
	if rec := m.do(t, "alice", "GET", fshort, nil, asPage); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/f/002" {
		t.Fatalf("a merged finding: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	b := m.do(t, "alice", "GET", fshort+"?source=1", nil, asPage).Body.String()
	if !strings.Contains(wfSection(t, b), `<span class="tag wtype">Duplicate</span><a class="idchip" href="/e/acme/f/002">F-002</a>`) {
		t.Fatalf("the merged finding's banner:\n%s", wfSection(t, b))
	}
}

// putWithdrawn stores a withdrawal of the finding fid of acme as an older
// YARS left it: without a type.
func (e *env) putWithdrawn(t *testing.T, fid string) {
	t.Helper()
	err := e.srv.Store.DB().TxFor("acme", func(tx *db.Tx) error {
		return tx.PutState("acme", fid, db.State{Status: workflow.Withdrawn, WithdrawnBy: "alice", WithdrawnReason: "old"})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// titleTD is the title cell of a findings or Search row.
func titleTD(row string) string {
	i := strings.Index(row, `<td class="title`)
	if i < 0 {
		return ""
	}
	c, _, _ := strings.Cut(row[i:], "</td>")
	return c
}

// A withdrawn row has its type under the title, in the title's cell. A row
// without a type, and one that is not withdrawn, are as they were, and so is
// the status filter.
func TestWithdrawnRowTypeTag(t *testing.T) {
	e := setup(t)
	old, open := e.second(t, "alice"), e.second(t, "alice")
	if err := e.srv.Store.Withdraw("acme", fdir, store.WithdrawAs{Type: "not_reproducible"}, "x", wAlice, nil); err != nil {
		t.Fatal(err)
	}
	e.putWithdrawn(t, "F-002")
	b := e.do(t, "alice", "GET", "/e/acme?status=withdrawn", nil, nil).Body.String()
	r := frow(b, fdir)
	if want := `<td class="title typed"><a href="` + fshort + `" title="SQL injection" data-nav id="row-` + fdir + `">SQL injection</a><span class="tag wtype">Not reproducible</span>`; titleTD(r) != want {
		t.Errorf("the typed row's title cell:\n%s\nwant\n%s", titleTD(r), want)
	}
	if strings.Count(r, `<span class="tag status-withdrawn">withdrawn</span>`) != 1 || strings.Count(r, "wtype") != 1 {
		t.Errorf("the typed row:\n%s", r)
	}
	plain := func(row, dir, fid string) {
		t.Helper()
		if want := `<td class="title"><a href="/e/acme/f/` + fid + `" title="XSS" data-nav id="row-` + dir + `">XSS</a>`; titleTD(row) != want {
			t.Errorf("%s's title cell:\n%s\nwant\n%s", dir, titleTD(row), want)
		}
	}
	plain(frow(b, old), old, "002")
	plain(frow(e.do(t, "alice", "GET", "/e/acme", nil, nil).Body.String(), open), open, "003")
	if seg := between(b, `aria-label="Status"`, "</nav>"); strings.Count(seg, "Withdrawn") != 1 || !strings.Contains(seg, ">Withdrawn · 2<") {
		t.Errorf("the status filter:\n%s", seg)
	}
	css := styleSheet(t)
	css.want(t, ".tag.wtype", "width: 152px")
	css.want(t, ".table td.typed > a", "display: block", "overflow: hidden", "text-overflow: ellipsis", "line-height: 18px")
	css.want(t, ".table td.typed > .tag", "display: flex", "height: 20px", "margin-top: 4px")
}

func TestSearchWithdrawnTypeTag(t *testing.T) {
	e := setup(t)
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	old := e.finds(t, "acme", "Old", "zqword")
	if err := e.srv.Store.Withdraw("acme", fdir, store.WithdrawAs{Type: "false_positive"}, "x", wAlice, nil); err != nil {
		t.Fatal(err)
	}
	e.putWithdrawn(t, "F-002")
	b := e.searched(t, "alice", "?q=zqword&status=withdrawn")
	rows := strings.Split(between(b, "<tbody>", "</tbody>"), "</tr>")
	if len(rows) != 3 { // and what follows the last
		t.Fatalf("%d rows:\n%s", len(rows)-1, rows)
	}
	typed, plain := titleTD(rows[0]), titleTD(rows[1])
	if want := `<td class="title typed"><a href="` + fshort + `?source=1#s-impact" title="SQL injection" data-nav id="row-acme-F-001">SQL injection</a><span class="tag wtype">False positive</span>`; typed != want {
		t.Errorf("the typed row's title cell:\n%s\nwant\n%s", typed, want)
	}
	if want := `<td class="title"><a href="` + findingURL("acme", old) + `?source=1#s-impact" title="Old" data-nav id="row-acme-F-002">Old</a>`; plain != want {
		t.Errorf("the row without a type:\n%s\nwant\n%s", plain, want)
	}
	if strings.Count(b, `<span class="tag status-withdrawn">`) != 2 || !strings.Contains(searchFilters(b), "Withdrawn · 2") {
		t.Errorf("the statuses:\n%s", searchFilters(b))
	}
}

func TestWithdrawPanelSimple(t *testing.T) {
	e := setupSimple(t)
	if _, err := e.srv.Store.CreateFinding("acme", "XSS", config.User{Username: "ben", Role: "director"}.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	inOrder(t, "simple", withdrawPanel(t, e.do(t, "anna", "GET", fshort, nil, nil).Body.String()),
		typeSelect, `<select name="wdup" disabled>`+dupNone+dupXSS+`</select>`, `<textarea name="reason" required`)
	e.do(t, "anna", "POST", fshort+"/action/withdraw", url.Values{"reason": {"x"}, "wtype": {"risk_accepted"}}, nil)
	if w := e.withdrawn(t); w.Type != "risk_accepted" || w.DuplicateOf != "" {
		t.Fatalf("%+v", w)
	}
}

// An archived engagement has no Withdraw, so no fields either.
func TestWithdrawFieldsArchived(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if b := e.do(t, "alice", "GET", fshort, nil, nil).Body.String(); strings.Contains(b, `name="wtype"`) {
		t.Fatalf("archived:\n%s", wfSection(t, b))
	}
}

// Opening Withdraw gives the focus to Type; Duplicate of follows it.
func TestWithdrawTypeScript(t *testing.T) {
	e := setup(t)
	js := e.appJS(t)
	inOrder(t, "yarsDupField", jsFunc(t, js, "function yarsDupField(type)", "\n}\n"), "select[name=wdup]", "type.value === 'duplicate'",
		"dup.disabled = !on;", "dup.required = on;", "if (!on) dup.value = '';")
	inOrder(t, "the panel's opening", jsFunc(t, js, "var tog = evt.target.closest('[data-reason-toggle]');", "yarsFocusToggle(id);"),
		"select[name=wtype]", "yarsDupField(type)", "textarea", ".focus()")
	wantAll(t, "app.js", js, "if (evt.target.name === 'wtype') yarsDupField(evt.target);")
}
