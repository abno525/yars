package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/notify"
	"github.com/abno525/yars/internal/store"
)

// l001 is a call on acme's lead L-001 with the arguments kv.
func l001(kv ...string) map[string]any {
	m := map[string]any{"engagement": "acme", "lead": "L-001"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// newLead is create_lead's arguments, with kv over them.
func newLead(kv ...string) map[string]any {
	m := l001(append([]string{"title", "Bucket listing", "text", "Anyone lists it."}, kv...)...)
	delete(m, "lead")
	return m
}

// sentLead is a lead as an answer of the server has it.
type sentLead struct {
	ID, State, Severity, Finding, Author, Created, Activity, Base string
	Replies                                                       int
	Untrusted                                                     struct {
		Title, Host string
		Reason      string `json:"dismiss_reason"`
	}
	Messages []struct {
		Kind, User, At, Value string
		Untrusted             *struct{ Text string }
	}
	More int `json:"messages_more"`
}

// readLead is acme's lead L-001 as read_lead gives it.
func (f *fx) readLead(u config.User) sentLead {
	f.t.Helper()
	text, isErr := f.wire(u, "read_lead", l001())
	var l sentLead
	if err := json.Unmarshal([]byte(text), &l); err != nil || isErr {
		f.t.Fatalf("read_lead: %v %s", err, text)
	}
	return l
}

// A lead from its creation to the finding made of it, through a token: each
// step as the website's, the audit rows name the lead or the finding, and
// the notice of a mention names the token.
func TestBoardToolsRoundTrip(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, bob)
	n := &notify.Notifier{DB: f.s.Store.DB(), Users: f.s.Users, CanSee: f.s.Store.CanSee}
	f.s.Store.OnEvent(n.Handle)
	tok := mcpToken("comment", "create")
	do := func(tool string, args map[string]any, target string) string {
		t.Helper()
		text, isErr := f.callTok(alice, tok, tool, args)
		if isErr {
			t.Fatalf("%s: %s", tool, text)
		}
		if got, want := f.auditRows()[0], "alice mcp."+tool+" "+target+" token #7"; got != want {
			t.Errorf("audit row %q, want %q", got, want)
		}
		return text
	}
	if text := do("create_lead", newLead("host", "s3.acme.example", "text", "Anyone lists it. @zed?"), "acme/L-001"); text != `{"ok":true,"id":"L-001","not_notified":["zed"]}` {
		t.Fatalf("create_lead: %s", text)
	}
	if text := do("post_lead", l001("lead", "1", "text", "@bob is it meant to?"), "acme/L-001"); text != `{"ok":true,"message":"posted to L-001"}` {
		t.Fatalf("post_lead: %s", text)
	}
	notes, err := f.s.Store.NotificationPage(bob, true, nil, 0, 50)
	if err != nil || len(notes) != 1 || notes[0].Ref != "L-001" || notes[0].Actor != "alice" || notes[0].Token != 7 {
		t.Fatalf("bob's notices: %+v %v", notes, err)
	}
	l := f.readLead(bob)
	if l.ID != "L-001" || l.State != "open" || l.Author != "alice" || l.Replies != 1 || l.Untrusted.Title != "Bucket listing" || l.Untrusted.Host != "s3.acme.example" ||
		len(l.Messages) != 2 || l.Messages[0].Untrusted.Text != "Anyone lists it. @zed?" || l.Messages[1].User != "alice" || l.Messages[1].At == "" || l.More != 0 {
		t.Fatalf("read_lead: %+v", l)
	}
	do("set_lead_state", l001("from", "open", "to", "analyzing"), "acme/L-001")
	do("set_lead_state", l001("from", "analyzing", "to", "confirmed"), "acme/L-001")
	do("set_lead_severity", l001("severity", "high"), "acme/L-001")
	// without host the host stays; the answer's base takes the next edit
	m := object(t, "edit", do("edit_lead", l001("base", l.Base, "title", " Public bucket "), "acme/L-001"))
	base, _ := m["base"].(string)
	if l = f.readLead(alice); l.Base != base || l.Untrusted.Title != "Public bucket" || l.Untrusted.Host != "s3.acme.example" || l.State != "confirmed" || l.Severity != "high" {
		t.Fatalf("after the edits: %+v, base %q", l, base)
	}
	do("edit_lead", l001("base", base, "title", "Public bucket", "host", ""), "acme/L-001")
	if l = f.readLead(alice); l.Untrusted.Host != "" {
		t.Fatalf("an empty host is not cleared: %+v", l)
	}
	if text := do("make_finding", l001(), "acme/F-002"); text != `{"ok":true,"id":"F-002","dir":"F-002-public-bucket"}` {
		t.Fatalf("make_finding: %s", text)
	}
	var fs []struct{ ID, Status, Severity, Author, Title string }
	itemsOf(t, f.ok(alice, "list_findings", map[string]any{"engagement": "acme"}), &fs)
	if i := slices.IndexFunc(fs, func(r struct{ ID, Status, Severity, Author, Title string }) bool { return r.ID == "F-002" }); i < 0 ||
		fs[i].Status != "draft" || fs[i].Severity != "high" || fs[i].Author != "alice" || fs[i].Title != "Public bucket" {
		t.Fatalf("findings %+v", fs)
	}
	l = f.readLead(alice)
	kinds := ""
	for _, e := range l.Messages {
		kinds += e.Kind + ":" + e.Value + " "
	}
	if l.Finding != "F-002" || kinds != "msg: msg: state:analyzing state:confirmed severity:high edit:title edit:host finding:F-002 " {
		t.Fatalf("the lead at the end: %s %+v", kinds, l)
	}

	// the finding is deleted on the server: from the next start on the lead
	// takes a new one, under a new number
	ed := filepath.Join(f.dir, "engagements", "acme")
	if err := os.RemoveAll(filepath.Join(ed, "findings", "F-002-public-bucket")); err != nil {
		t.Fatal(err)
	}
	commitIn(t, ed, "drop F-002")
	if _, err := f.s.Store.Recover(); err != nil {
		t.Fatal(err)
	}
	l = f.readLead(alice)
	if m := l.Messages[len(l.Messages)-1]; l.Finding != "" || l.State != "confirmed" || m.Kind != "gone" || m.Value != "F-002" || m.User != store.System.Name || m.Untrusted != nil {
		t.Fatalf("the lead of a deleted finding: %+v", l)
	}
	if text := do("make_finding", l001(), "acme/F-003"); text != `{"ok":true,"id":"F-003","dir":"F-003-public-bucket"}` {
		t.Fatalf("make_finding again: %s", text)
	}
}

func TestBoardToolsRefuse(t *testing.T) {
	f := newFx(t)
	st := f.s.Store
	if err := st.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	f.ok(alice, "create_lead", newLead())
	base := f.readLead(alice).Base
	const stale = "the lead changed since you read it; read_lead again and retry"
	states := "valid states: open, analyzing, confirmed, info, dismissed"
	type call struct {
		what       string
		u          config.User
		tool       string
		args       map[string]any
		code, says string
	}
	check := func(cs ...call) {
		t.Helper()
		for _, c := range cs {
			text, isErr := f.call(c.u, c.tool, c.args)
			refused(t, c.what, text, isErr, c.code, c.says)
		}
	}
	acme := func(kv ...string) map[string]any {
		m := l001(kv...)
		delete(m, "lead")
		return m
	}
	check(
		call{"a state that moved on", bob, "set_lead_state", l001("from", "analyzing", "to", "confirmed"), "conflict", stale},
		call{"a dismissal of a state that moved on", bob, "set_lead_state", l001("from", "analyzing", "to", "dismissed", "reason", "x"), "conflict", stale},
		call{"dismissed without a reason", bob, "set_lead_state", l001("from", "open", "to", "dismissed"), "invalid", `missing argument "reason"`},
		call{"a reason for another state", bob, "set_lead_state", l001("from", "open", "to", "info", "reason", "x"), "invalid", "reason goes with the state dismissed only"},
		call{"an unknown state", bob, "set_lead_state", l001("from", "open", "to", "done"), "invalid", `unknown state "done"; ` + states},
		call{"an unknown from", bob, "set_lead_state", l001("from", "new", "to", "open"), "invalid", `unknown state "new"; ` + states},
		call{"the state it has", bob, "set_lead_state", l001("from", "open", "to", "open"), "invalid", "Already open"},
		call{"a finding of an open lead", alice, "make_finding", l001(), "invalid", "Only a confirmed or info note becomes a finding"},
		call{"an unknown severity", alice, "set_lead_severity", l001("severity", "severe"), "invalid", `unknown severity "severe"; valid severities: critical`},
		call{"a stale base", alice, "edit_lead", l001("base", "stale", "title", "x"), "conflict", stale},
		call{"an empty base", alice, "edit_lead", l001("base", " ", "title", "x"), "invalid", `missing argument "base": call read_lead`},
		call{"an empty title", alice, "edit_lead", l001("base", base, "title", " "), "invalid", `missing argument "title"`},
		call{"a title of two lines", alice, "edit_lead", l001("base", base, "title", "a\nb"), "invalid", "Title: one line"},
		call{"an empty message", alice, "post_lead", l001("text", " "), "invalid", `missing argument "text"`},
		call{"a lead without text", alice, "create_lead", newLead("text", " "), "invalid", `missing argument "text"`},
		call{"a lead that starts confirmed", alice, "create_lead", newLead("state", "confirmed"), "invalid", `a new lead's state is open or info, not "confirmed"`},
		call{"a heading in the first message", alice, "create_lead", newLead("text", "## Impact"), "invalid", "No ## heading"},
		call{"a filter that is no state", alice, "list_leads", acme("state", "new"), "invalid", `unknown state "new"; ` + states},
		call{"a search over the limit", alice, "list_leads", acme("q", strings.Repeat("x", 201)), "invalid", "q: at most 200 characters"},
		call{"an unknown lead", alice, "read_lead", l001("lead", "L-009"), "not_found", "not found"},
		call{"a name that is no lead's", alice, "read_lead", l001("lead", "F-001"), "not_found", "not found"},
		call{"no lead", alice, "read_lead", l001("lead", " "), "invalid", `missing argument "lead"`},
		call{"no such engagement", dora, "list_leads", map[string]any{"engagement": "nope"}, "not_found", "not found"},
		call{"another team's board", pen2, "list_leads", map[string]any{"engagement": "beta"}, "not_found", "not found"},
		call{"a lead on another team's board", pen2, "create_lead", newLead("engagement", "beta"), "not_found", "not found"},
	)
	// a token needs the action of its own
	text, isErr := f.callTok(alice, mcpToken("create", "edit"), "post_lead", l001("text", "x"))
	refused(t, "a token without comment", text, isErr, "not_allowed", "this token may not comment or resolve")
	text, isErr = f.callTok(alice, mcpToken("comment"), "make_finding", l001())
	refused(t, "a token without create", text, isErr, "not_allowed", "this token may not create findings")
	if text, isErr = f.callTok(alice, mcpToken("read"), "read_lead", l001()); isErr {
		t.Errorf("read_lead with a read token: %s", text)
	}
	if l := f.readLead(alice); l.State != "open" || l.Replies != 0 || l.Severity != "" || len(l.Messages) != 1 {
		t.Fatalf("a refused call changed the lead: %+v", l)
	}

	f.ok(bob, "set_lead_state", l001("from", "open", "to", "info"))
	f.ok(bob, "make_finding", l001())
	const locked = "not allowed: the lead is a finding now (read only)"
	check(
		call{"a finding made twice", alice, "make_finding", l001(), "not_allowed", locked},
		call{"an edit of a lead that is a finding", alice, "edit_lead", l001("base", base, "title", "x"), "not_allowed", locked},
		call{"a message on it", alice, "post_lead", l001("text", "x"), "not_allowed", locked},
		call{"its state", alice, "set_lead_state", l001("from", "info", "to", "open"), "not_allowed", locked},
	)

	f.ok(alice, "create_lead", newLead())
	if err := st.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	check(
		call{"a lead, archived", alice, "create_lead", newLead(), "archived", "archived"},
		call{"a message, archived", alice, "post_lead", l001("lead", "2", "text", "x"), "archived", "archived"},
		call{"a state, archived", alice, "set_lead_state", l001("lead", "2", "from", "open", "to", "info"), "archived", "archived"},
		call{"a severity, archived", alice, "set_lead_severity", l001("lead", "2", "severity", "low"), "archived", "archived"},
		call{"an edit, archived", alice, "edit_lead", l001("lead", "2", "base", base, "title", "x"), "archived", "archived"},
		call{"a finding of an open lead, archived", alice, "make_finding", l001("lead", "2"), "archived", "archived"},
	)
	f.ok(alice, "read_lead", l001())
}

// The finding is there and only the lead's link to it failed: the answer
// names the finding, and the log has the failure.
func TestMakeFindingWithoutItsLink(t *testing.T) {
	f := newFx(t)
	logged := serverLog(f.s)
	f.ok(alice, "create_lead", newLead("state", "info"))
	f.s.Store.OnEvent(func(e store.Event) {
		if e.Kind == store.EventCreated {
			if _, err := f.s.Store.DB().Exec("UPDATE board_notes SET finding = 'elsewhere'"); err != nil {
				t.Error(err)
			}
		}
	})
	ctx := logs.WithRequest(t.Context(), &logs.Request{ID: "0a1b2c3d"})
	if text, err := makeFinding(f.s, ctx, alice, l001()); err != nil || text != `{"ok":true,"id":"F-002","dir":"F-002-bucket-listing"}` {
		t.Fatalf("%s %v", text, err)
	}
	r, ok := failure(logged, "mcp: a lead is not linked to the finding made of it", "make_finding", "alice")
	if !ok || r.Str("req") != "0a1b2c3d" || r.Str("lead") != "L-001" || r.Str("finding") != "F-002" {
		t.Fatalf("the log: %q", logged.Text())
	}
}

// The board has no roles: every account of the simple workflow works it.
func TestBoardToolsSimple(t *testing.T) {
	f := newSimpleFx(t)
	if text := f.ok(ben, "create_lead", newLead("state", "info")); !strings.HasPrefix(text, `{"ok":true,"id":"L-001"`) {
		t.Fatalf("%s", text)
	}
	f.ok(anna, "post_lead", l001("text", "seen it too"))
	f.ok(ben, "set_lead_state", l001("from", "info", "to", "confirmed"))
	if text := f.ok(ben, "make_finding", l001()); !strings.Contains(text, `"id":"F-002"`) {
		t.Fatalf("%s", text)
	}
	if ref, err := f.s.Store.Finding("acme", "F-002-bucket-listing"); err != nil || ref.F.Meta.Author != "ben" || ref.F.Meta.Status != "draft" {
		t.Fatalf("%+v %v", ref, err)
	}
}

// list_leads gives the latest activity first, filtered and a page at a time.
func TestListLeads(t *testing.T) {
	f := newFx(t)
	for i := 1; i <= 5; i++ {
		f.ok(alice, "create_lead", newLead("title", fmt.Sprintf("Lead %d", i), "host", fmt.Sprintf("h%d.example", i)))
	}
	f.ok(bob, "post_lead", l001("text", "x"))
	f.ok(bob, "set_lead_state", l001("lead", "2", "from", "open", "to", "dismissed", "reason", "by design"))
	page := func(a map[string]any) (string, string) {
		t.Helper()
		a["engagement"] = "acme"
		text := f.ok(alice, "list_leads", a)
		var l []sentLead
		itemsOf(t, text, &l)
		ids := ""
		for _, x := range l {
			ids += x.ID + " "
		}
		next, _ := object(t, "page", text)["next"].(string)
		return ids, next
	}
	for _, c := range []struct {
		args       map[string]any
		want, next string
	}{
		{map[string]any{}, "L-002 L-001 L-005 L-004 L-003 ", ""},
		{map[string]any{"limit": 2}, "L-002 L-001 ", "2"},
		{map[string]any{"limit": 2, "cursor": "2"}, "L-005 L-004 ", "4"},
		{map[string]any{"limit": 2, "cursor": "4"}, "L-003 ", ""},
		{map[string]any{"cursor": "9"}, "", ""},
		{map[string]any{"state": "dismissed"}, "L-002 ", ""},
		{map[string]any{"q": " H4.EX "}, "L-004 ", ""},
		{map[string]any{"q": "lead", "state": "open", "limit": 1}, "L-001 ", "1"},
		{map[string]any{"q": "%"}, "", ""},
	} {
		if ids, next := page(c.args); ids != c.want || next != c.next {
			t.Errorf("%v: %q next %q, want %q %q", c.args, ids, next, c.want, c.next)
		}
	}
}

// A long thread comes with its first message and the newest ones.
func TestReadLeadLongThread(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "create_lead", newLead("text", "the first"))
	for i := range maxLeadEntries + 2 {
		if err := f.s.Store.PostNote("acme", 1, fmt.Sprint("reply ", i), bob); err != nil {
			t.Fatal(err)
		}
	}
	l := f.readLead(alice)
	if len(l.Messages) != maxLeadEntries || l.More != 3 || l.Messages[0].Untrusted.Text != "the first" || l.Messages[1].Untrusted.Text != "reply 3" ||
		l.Messages[maxLeadEntries-1].Untrusted.Text != fmt.Sprint("reply ", maxLeadEntries+1) {
		t.Fatalf("%d entries, %d more, second %+v", len(l.Messages), l.More, l.Messages[1])
	}
}

// Reading a lead leaves it new to its reader: seen is the website's.
func TestReadLeadLeavesItUnseen(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "create_lead", newLead())
	f.readLead(bob)
	if n, err := f.s.Store.UnseenCount(bob, "acme"); err != nil || n != 1 {
		t.Fatalf("%d new leads, %v", n, err)
	}
}

// A retry with the same key makes no second lead and posts no second message.
func TestBoardToolsIdempotent(t *testing.T) {
	f, one, _ := keyFx(t)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{{"create_lead", newLead("idempotency_key", "lead-1")}, {"post_lead", l001("text", "x", "idempotency_key", "post-1")}} {
		first, isErr := f.wireTok(alice, one, c.tool, c.args)
		if isErr {
			t.Fatal(first)
		}
		if again, isErr := f.wireTok(alice, one, c.tool, c.args); isErr || again != first {
			t.Errorf("%s again: %s, first %s", c.tool, again, first)
		}
	}
	if notes, err := f.s.Store.Notes("acme", store.NoteFilter{}, dora); err != nil || len(notes) != 1 || notes[0].Replies != 1 {
		t.Fatalf("%+v %v", notes, err)
	}
}

// What people typed on the board is under untrusted; the server's own
// values of the thread are not.
func TestLeadTextIsUnderUntrusted(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "create_lead", newLead("title", planted+" (a title)", "host", planted+" (a host)", "text", planted+" (a message)"))
	f.ok(alice, "set_lead_state", l001("from", "open", "to", "dismissed", "reason", planted+" (a reason)"))
	for tool, says := range map[string][]string{"list_leads": {"(a title)", "(a host)"}, "read_lead": {"(a title)", "(a host)", "(a message)", "(a reason)"}} {
		text, isErr := f.wire(bob, tool, l001())
		if isErr {
			t.Fatalf("%s: %s", tool, text)
		}
		for _, s := range says {
			if !strings.Contains(text, planted+" "+s) {
				t.Errorf("%s lacks %s: %s", tool, s, text)
			}
		}
		if b, _ := json.Marshal(withoutUntrusted(object(t, tool, text))); strings.Contains(string(b), planted) || !strings.Contains(string(b), `"L-001"`) || !strings.Contains(string(b), `"dismissed"`) {
			t.Errorf("%s without untrusted: %s", tool, b)
		}
	}
	if l := f.readLead(bob); l.Untrusted.Reason != planted+" (a reason)" {
		t.Errorf("the dismissal's reason: %+v", l.Untrusted)
	}
	// a kind of entry the server does not know is a person's text
	if e := leadEntryOf(store.NoteMsg{Kind: "later", Text: planted}); e.Value != "" || e.Theirs == nil || e.Theirs.Text != planted {
		t.Errorf("an unknown kind: %+v", e)
	}
	if e := leadEntryOf(store.NoteMsg{Kind: db.KindSeverity}); e.Theirs != nil {
		t.Errorf("a cleared severity: %+v", e)
	}
}
