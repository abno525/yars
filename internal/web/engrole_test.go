package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/mcp"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

var wPen2 = config.User{Username: "pen2", Role: "pentester"}

// teamRole gives user a role on eng's team as dora.
func (e *env) teamRole(t *testing.T, eng, user, role string) {
	t.Helper()
	if err := e.srv.Store.SetMemberRole(eng, user, role, wDora); err != nil {
		t.Fatal(err)
	}
}

// leadOfAcme puts pen2 on the teams of acme and beta, as a lead of acme.
func (e *env) leadOfAcme(t *testing.T) {
	t.Helper()
	e.pen2(t)
	e.newEng(t, "beta", "alice", "bob", "pen2")
	e.teamRole(t, "acme", "pen2", store.MemberLead)
}

// memberRow is user's row in the Team panel that viewer gets.
func (e *env) memberRow(t *testing.T, viewer, user string) string {
	t.Helper()
	b := e.do(t, viewer, "GET", "/e/acme/settings", nil, nil).Body.String()
	for _, r := range strings.Split(between(b, `<table class="table stable teamtable flush">`, "</table>"), "<tr>") {
		if strings.Contains(r, `<td class="strong clip">`+user+`</td>`) {
			return r
		}
	}
	t.Fatalf("%s sees no row of %s:\n%s", viewer, user, b)
	return ""
}

// The Role cell is a select for who may change it: Lead is for directors and
// admins to give, and a lead's row is text for another lead.
func TestTeamRoleSelect(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	const lead, sel = `<option value="lead"`, `<select name="role"`
	r := e.memberRow(t, "dora", "pen2")
	wantAll(t, "dora's row of pen2", r, sel, `aria-label="Role of pen2"`, "data-choose",
		`<option value="" selected>As account · pentester</option>`, `<option value="reviewer">Reviewer</option>`, lead+`>Lead</option>`)
	if r := e.memberRow(t, "alice", "pen2"); strings.Contains(r, "<select") || !strings.Contains(r, `<td class="muted">pentester</td>`) {
		t.Errorf("alice's row of pen2: %s", r)
	}
	set := func(viewer, user, role string, code int) {
		t.Helper()
		if rec := e.do(t, viewer, "POST", "/e/acme/settings/team/role", url.Values{"user": {user}, "role": {role}}, nil); rec.Code != code {
			t.Errorf("%s sets %s to %q: %d %s", viewer, user, role, rec.Code, rec.Body.String())
		}
	}
	set("alice", "pen2", "lead", http.StatusForbidden)
	set("dora", "pen2", "director", http.StatusBadRequest)
	set("dora", "nobody", "lead", http.StatusNotFound)
	set("dora", "pen2", "lead", http.StatusSeeOther)
	set("dora", "alice", "lead", http.StatusSeeOther)
	if r := e.memberRow(t, "dora", "pen2"); !strings.Contains(r, lead+` selected>Lead</option>`) {
		t.Errorf("the saved role is not shown: %s", r)
	}
	if r := e.memberRow(t, "bob", "pen2"); strings.Contains(r, "<select") || !strings.Contains(r, `<td class="muted">Lead</td>`) {
		t.Errorf("bob's row of pen2: %s", r)
	}
	// a lead: not their own row, nor another lead's; no Lead to give
	for _, u := range []string{"pen2", "alice"} {
		if r := e.memberRow(t, "pen2", u); strings.Contains(r, "<select") || strings.Contains(r, "Remove") || !strings.Contains(r, `<span class="slot w96">`) {
			t.Errorf("a lead's row of %s: %s", u, r)
		}
	}
	if r := e.memberRow(t, "pen2", "bob"); !strings.Contains(r, sel) || strings.Contains(r, lead) || !strings.Contains(r, "Remove") {
		t.Errorf("a lead's row of bob: %s", r)
	}
	set("pen2", "bob", "lead", http.StatusForbidden)
	set("pen2", "alice", "", http.StatusForbidden)
	set("pen2", "bob", "reviewer", http.StatusSeeOther)
	set("dora", "alice", "", http.StatusSeeOther)
	set("pen2", "alice", "reviewer", http.StatusSeeOther)
	// archived: text, and no change
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if r := e.memberRow(t, "dora", "alice"); strings.Contains(r, "<select") || !strings.Contains(r, `<td class="muted">Reviewer</td>`) {
		t.Errorf("archived: %s", r)
	}
	set("dora", "alice", "", http.StatusForbidden)
}

// The simple workflow has no roles on a team either.
func TestSimpleTeamHasNoRole(t *testing.T) {
	e := setupSimple(t)
	b := e.do(t, "anna", "GET", "/e/acme/settings", nil, nil).Body.String()
	if strings.Contains(b, "team/role") || strings.Contains(b, "As account") {
		t.Error("a role in the Team panel")
	}
	if rec := e.do(t, "anna", "POST", "/e/acme/settings/team/role", url.Values{"user": {"ben"}, "role": {"lead"}}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("a role is set: %d", rec.Code)
	}
}

// What a lead of acme finds on its pages, and what stays with directors.
func TestLeadPages(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.leadOfAcme(t)
	get := func(path string) string {
		t.Helper()
		rec := e.do(t, "pen2", "GET", path, nil, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	b := get(fpath)
	wantAll(t, "the bar", wfBar(t, b), "action/reopen", "action/report", "action/withdraw")
	wantAll(t, "the finding", b, `href="`+fshort+`/merge"`)
	b = get("/e/acme/export")
	wantAll(t, "the Export page", b, `formaction="/e/acme/export/issue"`, `id="pick-`+fdir+`" checked`)
	for _, no := range []string{`href="/e/acme/export/setup"`, `href="/e/acme/export/brands"`, "/retest/new"} {
		if strings.Contains(b, no) {
			t.Errorf("the Export page has %s", no)
		}
	}
	wantAll(t, "the Settings tab", get("/e/acme/settings"), `action="/e/acme/settings"`, `action="/e/acme/settings/team"`)
	if b := get("/e/beta/settings"); strings.Contains(b, `action="/e/beta/settings"`) || strings.Contains(b, "/settings/team") {
		t.Error("the lead of acme changes beta")
	}
	if b := between(get("/engagements"), "<main", "</main>"); !strings.Contains(b, `action="/e/acme/archive"`) || strings.Contains(b, `action="/e/beta/archive"`) || strings.Contains(b, "/engagements/new") {
		t.Errorf("the engagements list:\n%s", b)
	}
	// by hand
	for _, c := range []struct {
		method, path string
		form         url.Values
	}{
		{"GET", "/e/acme/export/setup", nil}, {"POST", "/e/acme/export/setup", url.Values{"id": {"x"}}}, {"POST", "/e/acme/export/setup/delete", url.Values{"id": {"x"}}},
		{"GET", "/e/acme/export/brands", nil}, {"POST", "/e/acme/export/brands", url.Values{"id": {"x"}}}, {"POST", "/e/acme/export/brands/delete", url.Values{"id": {"x"}}},
		{"GET", "/e/acme/retest/new", nil}, {"POST", "/e/acme/retest/new", url.Values{"id": {"rt"}, "name": {"RT"}, "finding": {fdir}}},
		{"POST", "/engagements/new", url.Values{"id": {"gamma"}, "name": {"Gamma"}}}, {"GET", "/admin/users", nil},
		{"POST", "/e/beta/archive", url.Values{}}, {"POST", "/e/beta/settings", url.Values{"name": {"Mine"}}}, {"GET", "/e/beta/export/issue", nil},
	} {
		if rec := e.do(t, "pen2", c.method, c.path, c.form, nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s: %d", c.method, c.path, rec.Code)
		}
	}
	// what a role gives: a merge, an old text, the CVSS editor, the settings
	if rec := e.do(t, "pen2", "GET", fpath+"/merge", nil, nil); rec.Code != 200 {
		t.Errorf("Merge: %d", rec.Code)
	}
	if rec := e.do(t, "pen2", "GET", fpath+"/s/Description/edit", nil, nil); rec.Code != 200 {
		t.Errorf("the editor of a complete finding: %d", rec.Code)
	}
	if rec := e.do(t, "pen2", "POST", "/e/acme/settings", url.Values{"name": {"ACME 2"}}, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("the settings: %d", rec.Code)
	}
	if rec := e.do(t, "pen2", "POST", "/e/acme/archive", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("archive: %d", rec.Code)
	}
	if b := get("/e/acme"); !strings.Contains(b, `action="/e/acme/reopen"`) || strings.Contains(b, `href="/e/acme/delete"`) {
		t.Error("the lead's bar has no Reopen, or has Delete")
	} else if row := between(b, `<div class="actions">`, "</div>"); !strings.HasSuffix(strings.TrimSpace(row), "</form>") {
		t.Errorf("Reopen is not the last thing in the lead's row:\n%s", row)
	}
	if b := e.do(t, "dora", "GET", "/e/acme", nil, nil).Body.String(); !strings.Contains(b, `href="/e/acme/delete"`) {
		t.Error("no Delete for the director")
	}
	// an archived engagement is deleted by a director
	if rec := e.do(t, "pen2", "POST", "/e/acme/delete", url.Values{"typed": {"acme"}}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("delete: %d", rec.Code)
	}
	if rec := e.do(t, "pen2", "POST", "/e/acme/reopen", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("reopen: %d", rec.Code)
	}
}

// Approve pressed on a page from before the role was taken away: refused.
func TestLeadRoleTakenBeforeApprove(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.toVerification(t)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	form := e.seenForm(t, "pen2")
	e.teamRole(t, "acme", "pen2", "")
	e.do(t, "pen2", "POST", fpath+"/action/approve", form, nil)
	if e.status(t) != "verification" {
		t.Fatalf("approved without the role: %s", e.status(t))
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	e.do(t, "pen2", "POST", fpath+"/action/approve", form, nil)
	if e.status(t) != "complete" {
		t.Fatalf("the lead's approve: %s", e.status(t))
	}
}

// A lead issues a report of their engagement and takes the newest back. Who
// lost the role while the file was made issues nothing.
func TestLeadIssuesReport(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	e.leadOfAcme(t)
	if rec := e.do(t, "pen2", "GET", issuePath+"?finding="+fdir, nil, nil); rec.Code != 200 {
		t.Fatalf("the Issue page: %d", rec.Code)
	}
	press := func(change func()) {
		t.Helper()
		if rec := e.pressIssue(t, "pen2", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
			t.Fatalf("Issue: %d", rec.Code)
		}
		e.pandocStarted(t)
		change()
		e.openGate(t)
		e.jobEnded(t, "pen2")
	}
	press(func() { e.teamRole(t, "acme", "pen2", "") })
	if is := e.issuedOf(t, "acme"); len(is) != 0 {
		t.Fatalf("issued without the role: %+v", is)
	}
	if rec := e.do(t, "pen2", "GET", issuePath+"?finding="+fdir, nil, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "only a director or a lead of this engagement can issue a report") {
		t.Fatalf("the Issue page without the role: %d %s", rec.Code, rec.Body.String())
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	e.keepIssue(t, wPen2, "0.1", store.IssueDraft)
	if b := e.onExport(t, "pen2"); !strings.Contains(b, `action="/e/acme/export/issued/0.1/remove"`) {
		t.Error("no Remove for the lead")
	}
	if b := e.onExport(t, "alice"); strings.Contains(b, "issued/0.1/remove") {
		t.Error("Remove for a pentester")
	}
	if rec := e.do(t, "pen2", "POST", issuedPath+"0.1/remove", url.Values{}, nil); rec.Code != http.StatusSeeOther || len(e.issuedOf(t, "acme")) != 0 {
		t.Errorf("remove: %d", rec.Code)
	}
	// the gate stays open: with the role the report arrives
	if rec := e.pressIssue(t, "pen2", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("Issue again: %d", rec.Code)
	}
	slot := e.jobEnded(t, "pen2")
	if is := e.issuedOf(t, "acme"); len(is) != 1 || is[0].By != "pen2" {
		t.Errorf("the lead's report: %+v\n%s", is, slot)
	}
}

// A lead sends anybody's finding of their engagement, on the page and over MCP.
// The job asks the role again when it leaves the queue.
func TestMCPLeadExports(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.leadOfAcme(t)
	free := e.busyWorkers(t)
	id := e.mcpStart(t, wPen2, "docx", fdir)
	e.teamRole(t, "acme", "pen2", "")
	free()
	if j := e.mcpEnded(t, wPen2, id); j.State != jobFailed || !strings.Contains(j.Reason, "only the author") || e.status(t) != "complete" {
		t.Fatalf("sent without the role: %+v %s", j, e.status(t))
	}
	if _, err := e.srv.MCPExports().Start(wPen2, "acme", "docx", []string{fdir}); err != mcp.Refuse("not_allowed", "F-001: only the author, a director or a lead can send a finding") {
		t.Fatalf("without the role: %v", err)
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	if j := e.mcpEnded(t, wPen2, e.mcpStart(t, wPen2, "docx", fdir)); j.State != jobReady || e.status(t) != "reported" {
		t.Fatalf("the lead's send: %+v %s", j, e.status(t))
	}
}

// The role of one engagement classifies its findings only.
func TestInboxRoleStaysInItsRow(t *testing.T) {
	e := setup(t)
	e.leadOfAcme(t)
	e.toVerification(t)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	other := e.toSignedOff(t, "beta", "Zebra")
	b := e.do(t, "pen2", "GET", "/inbox", nil, nil).Body.String()
	q := queue(b, "approve")
	if !strings.Contains(q, `data-key="acme/`+fdir+`"`) || strings.Contains(b, "beta/"+other) {
		t.Fatalf("the lead's inbox:\n%s", b)
	}
	// their own queues stay, and the bar across engagements is a director's
	if queue(b, "threads") == "" || strings.Contains(q, `name="id"`) {
		t.Errorf("the lead's layout:\n%s", b)
	}
	if rec := e.do(t, "pen2", "POST", "/inbox/bulk", url.Values{"action": {"approve"}, "id": {"acme/" + fdir}}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("a bulk run on the Inbox: %d", rec.Code)
	}
}

// The director's bar over the Inbox offers who reviews by a role in an
// engagement of its rows, and a row of another engagement skips them.
func TestInboxAssignsReviewerThere(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.newEng(t, "beta", "alice", "bob", "pen2")
	e.toVerification(t)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	other := e.toSignedOff(t, "beta", "Zebra")
	const pick = `name="reviewer" value="pen2"`
	has := func() bool {
		t.Helper()
		return strings.Contains(e.do(t, "dora", "GET", "/inbox", nil, nil).Body.String(), pick)
	}
	if has() {
		t.Error("a pentester can be picked")
	}
	e.newEng(t, "gamma", "pen2")
	e.teamRole(t, "gamma", "pen2", store.MemberReviewer)
	if has() {
		t.Error("a reviewer of an engagement without a row can be picked")
	}
	e.teamRole(t, "acme", "pen2", store.MemberReviewer)
	if !has() {
		t.Error("the reviewer there cannot be picked")
	}
	hx := map[string]string{"HX-Request": "true"}
	b := e.do(t, "dora", "POST", "/inbox/bulk", url.Values{"action": {"reviewers"}, "reviewer": {"pen2"}, "id": {"acme/" + fdir, "beta/" + other}}, hx).Body.String()
	if !strings.Contains(b, "· 1 skipped") || !strings.Contains(b, "pen2 is not a reviewer, director or lead on this") {
		t.Errorf("the run:\n%s", b)
	}
	if ref, err := e.srv.Store.Finding("acme", fdir); err != nil || !strings.Contains(strings.Join(ref.F.Meta.Reviewers, ","), "pen2") {
		t.Errorf("reviewers %v %v", ref.F.Meta.Reviewers, err)
	}
}

// A role given or taken away is in the Inbox at once.
func TestInboxRoleChange(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.toComplete(t)
	has := func(want bool) {
		t.Helper()
		b := e.do(t, "pen2", "GET", "/inbox", nil, nil).Body.String()
		if got := strings.Contains(queue(b, "report"), `data-key="acme/`+fdir+`"`); got != want {
			t.Fatalf("Ready to mark reported has the finding: %v, want %v", got, want)
		}
	}
	has(false)
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	has(true)
	e.teamRole(t, "acme", "pen2", "")
	has(false)
}

// A bulk run in an engagement is judged by the role there.
func TestBulkAsReviewerThere(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.toVerification(t)
	st := e.srv.Store
	assign := url.Values{"action": {"reviewers"}, "reviewer": {"pen2"}, "id": {"001"}}
	if rec := e.do(t, "pen2", "POST", "/e/acme/bulk", assign, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("a pentester assigns: %d", rec.Code)
	}
	e.teamRole(t, "acme", "pen2", store.MemberReviewer)
	b := e.do(t, "dora", "GET", "/e/acme", nil, nil).Body.String()
	if !strings.Contains(b, `name="reviewer" value="pen2"`) {
		t.Error("the reviewer there cannot be picked")
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/bulk", assign, nil); rec.Code != 200 {
		t.Fatalf("dora assigns: %d", rec.Code)
	}
	if rec := e.do(t, "pen2", "POST", "/e/acme/bulk", url.Values{"action": {"clear"}, "id": {"001"}}, nil); rec.Code != 200 {
		t.Fatalf("the reviewer's bulk sign-off: %d %s", rec.Code, rec.Body.String())
	}
	ref, err := st.Finding("acme", fdir)
	if err != nil || len(ref.F.Meta.ClearedBy) != 1 || ref.F.Meta.ClearedBy[0] != "pen2" {
		t.Fatalf("signed off by %v %v", ref.F.Meta.ClearedBy, err)
	}
	// "all" adds the reviewers there too
	if err := st.SetReviewers("acme", fdir, []string{"bob"}, wDora); err != nil {
		t.Fatal(err)
	}
	e.do(t, "dora", "POST", fpath+"/reviewers", url.Values{"all": {"1"}}, nil)
	if ref, _ = st.Finding("acme", fdir); !strings.Contains(strings.Join(ref.F.Meta.Reviewers, ","), "pen2") {
		t.Errorf("all reviewers: %v", ref.F.Meta.Reviewers)
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	if rec := e.do(t, "pen2", "POST", "/e/acme/bulk", url.Values{"action": {"approve"}, "id": {"001"}}, nil); rec.Code != 200 {
		t.Errorf("a lead's bulk approve: %d %s", rec.Code, rec.Body.String())
	}
}

// A role there takes no bulk action away: a reviewer's account as Lead signs
// off, an author as Reviewer withdraws their draft.
func TestBulkKeepsTheAccounts(t *testing.T) {
	e := setup(t)
	e.toVerification(t)
	run := func(user string, form url.Values) {
		t.Helper()
		if rec := e.do(t, user, "POST", "/e/acme/bulk", form, nil); rec.Code != 200 {
			t.Fatalf("%s: %d %s", user, rec.Code, rec.Body.String())
		}
	}
	e.teamRole(t, "acme", "bob", store.MemberLead)
	run("bob", url.Values{"action": {"clear"}, "id": {"001"}})
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil || strings.Join(ref.F.Meta.ClearedBy, ",") != "bob" {
		t.Fatalf("signed off by %v %v", ref.F.Meta.ClearedBy, err)
	}
	e.teamRole(t, "acme", "alice", store.MemberReviewer)
	run("alice", url.Values{"action": {"take_back"}, "id": {"001"}})
	run("alice", url.Values{"action": {"withdraw"}, "id": {"001"}, "reason": {"x"}, "wtype": {"other"}})
	if got := e.status(t); got != "withdrawn" {
		t.Errorf("the author's withdraw: %s", got)
	}
}

// Assign all takes every reviewer's account, one that leads here too.
func TestAllReviewersTakesALead(t *testing.T) {
	e := setup(t)
	e.teamRole(t, "acme", "carol", store.MemberLead)
	e.do(t, "dora", "POST", fpath+"/reviewers", url.Values{"all": {"1"}}, nil)
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ref.F.Meta.Reviewers, ","); got != "bob,carol" {
		t.Errorf("all reviewers: %s", got)
	}
}

// The page of a purge names no retest that the lead cannot see.
func TestLeadPurgeNamesNoOther(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	e.retestOfTest(t, "rt")
	page := func() string {
		t.Helper()
		rec := e.do(t, "pen2", "GET", fpath+"/attachments/cap.pcap/purge", nil, nil)
		if rec.Code != 200 {
			t.Fatalf("the page: %d %s", rec.Code, rec.Body.String())
		}
		return between(rec.Body.String(), `<form class="newf"`, "</form>")
	}
	if b := page(); !strings.Contains(b, "/e/rt/") {
		t.Fatalf("the retest is not named:\n%s", b)
	}
	if err := e.srv.Store.RemoveMember("rt", "pen2", wDora); err != nil {
		t.Fatal(err)
	}
	if b := page(); strings.Contains(b, "/e/rt/") || strings.Contains(b, "RT") || !strings.Contains(b, `<tr><th>Kept in</th><td title="1 hidden">1 hidden</td></tr>`) {
		t.Fatalf("a retest the lead cannot see is named, or not counted:\n%s", b)
	}
}

// A lead of one engagement moves nothing; of both, between the two.
func TestLeadMovePage(t *testing.T) {
	e := setup(t)
	e.leadOfAcme(t)
	e.newEng(t, "gamma", "alice", "pen2")
	if b := e.do(t, "pen2", "GET", fpath, nil, nil).Body.String(); strings.Contains(b, fshort+"/move") {
		t.Error("Move to for a lead of one engagement")
	}
	if rec := e.do(t, "pen2", "GET", movePath, nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("the Move page of a lead of one: %d", rec.Code)
	}
	if rec := e.pressMove(t, "pen2", "beta", false); rec.Code != http.StatusForbidden {
		t.Errorf("a move by a lead of one: %d", rec.Code)
	}
	e.teamRole(t, "beta", "pen2", store.MemberLead)
	if b := e.do(t, "pen2", "GET", fpath, nil, nil).Body.String(); !strings.Contains(b, fshort+"/move") {
		t.Error("no Move to for a lead of both")
	}
	b := e.do(t, "pen2", "GET", movePath, nil, nil).Body.String()
	if targetRow(b, "beta") == "" || strings.Contains(between(b, "<main", "</main>"), "gamma") {
		t.Errorf("the targets:\n%s", between(b, "<main", "</main>"))
	}
	if rec := e.pressMove(t, "pen2", "gamma", false); rec.Code == http.StatusSeeOther {
		t.Error("moved to an engagement the account does not lead")
	}
	if rec := e.pressMove(t, "pen2", "beta", false); rec.Code != http.StatusSeeOther {
		t.Errorf("the move: %d %s", rec.Code, rec.Body.String())
	}
}

// A move a director began to an engagement the lead cannot see: the lead does
// not end it, and reads no name of it.
func TestLeadOpenMoveElsewhere(t *testing.T) {
	e := setupSerial(t)
	e.pen2(t)
	e.newEng(t, "beta", "alice")
	e.newEng(t, "gamma", "pen2")
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	e.teamRole(t, "gamma", "pen2", store.MemberLead)
	remove := e.waitingMove(t, false)
	remove()
	rec := e.do(t, "pen2", "GET", movePath, nil, nil)
	b := between(rec.Body.String(), "<main", "</main>")
	if strings.Contains(b, "beta") || strings.Contains(rec.Body.String(), ">Move</button>") && !strings.Contains(b, "disabled") {
		t.Errorf("the page of an open move: %d\n%s", rec.Code, b)
	}
	// they cannot press Move again: who can is named
	const ask = "the move of F-001 is not finished; ask a director"
	if !strings.Contains(b, ask) || strings.Contains(b, "press Move again") {
		t.Errorf("the page tells the lead:\n%s", b)
	}
	if rec := e.pressMove(t, "pen2", "beta", false); rec.Code == http.StatusSeeOther {
		t.Error("the lead ended a director's move")
	}
	if rec := e.pressMove(t, "pen2", "gamma", false); !strings.Contains(rec.Body.String(), ask) {
		t.Errorf("Move to another: %d %s", rec.Code, between(rec.Body.String(), "<main", "</main>"))
	}
	if rec := e.pressMove(t, "dora", "beta", false); rec.Code != http.StatusSeeOther {
		t.Errorf("the director ends it: %d", rec.Code)
	}
}

// The same with the finding deleted here already: there is no page.
func TestLeadOpenMoveGone(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.newEng(t, "beta", "alice")
	e.newEng(t, "gamma", "pen2")
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	e.teamRole(t, "gamma", "pen2", store.MemberLead)
	if err := e.srv.Store.DB().Tx(func(tx *db.Tx) error {
		_, err := tx.Exec("CREATE TRIGGER no_end BEFORE UPDATE OF done ON moves BEGIN SELECT RAISE(ABORT, 'no'); END")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.pressMove(t, "dora", "beta", false)
	if _, err := e.srv.Store.Finding("acme", fdir); err == nil {
		t.Fatal("the old folder is there: the test shows nothing")
	}
	rec := e.do(t, "pen2", "GET", movePath, nil, nil)
	if b := rec.Body.String(); rec.Code != http.StatusConflict || strings.TrimSpace(b) != "the move of F-001 is not finished; ask a director" {
		t.Errorf("the page: %d %s", rec.Code, b)
	}
}
