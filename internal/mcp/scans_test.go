package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// scanCSV has five issues: ids 1 to 5 in the order of the file.
const scanCSV = `title,severity,host,port,description,solution,evidence,references,id
Old TLS,low,a.test,443,TLS 1.0 is on.,Turn it off.,TLSv1.0,CVE-2011-3389,T-1
Old TLS,low,b.test,443,,,,,T-1
Default password,critical,a.test,8443,admin and admin,Set one.,login ok,,T-2
Open port,info,a.test,22,,,,,P-22
Weak cipher,low,a.test,443,RC4 is on.,,,,T-3
Banner,info,a.test,80,,,,,P-80
`

// scanned imports a scanner's file into acme as u.
func (f *fx) scanned(u config.User, file string) {
	f.t.Helper()
	if _, err := f.s.Store.ImportScan(f.t.Context(), "acme", "a.scan", strings.NewReader(file), u, nil); err != nil {
		f.t.Fatal(err)
	}
}

// acme is the arguments of a call on acme: with("k", "v", …).
func acme(kv ...string) map[string]any {
	m := map[string]any{"engagement": "acme"}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// scanIDs are the issues list_scan_issues gives for a, in its order.
func (f *fx) scanIDs(u config.User, a map[string]any) string {
	f.t.Helper()
	var l []struct{ ID string }
	itemsOf(f.t, f.ok(u, "list_scan_issues", a), &l)
	var ids []string
	for _, is := range l {
		ids = append(ids, is.ID)
	}
	return strings.Join(ids, " ")
}

func TestListScanIssues(t *testing.T) {
	f := newFx(t)
	if text, _ := f.wire(alice, "list_scan_issues", acme()); text != `{"ok":true,"items":[],"next":""}` {
		t.Errorf("no scan: %s", text)
	}
	f.scanned(alice, scanCSV)
	text, _ := f.wire(alice, "list_scan_issues", acme("limit", "2"))
	if want := `{"ok":true,"items":[` +
		`{"id":"2","tool":"csv","state":"new","severity":"critical","assets":1,"untrusted":{"title":"Default password","key":"T-2"}},` +
		`{"id":"1","tool":"csv","state":"new","severity":"low","assets":2,"untrusted":{"title":"Old TLS","key":"T-1"}}],"next":"2"}`; text != want {
		t.Errorf("the list: %s\nwant %s", text, want)
	}
	f.ok(alice, "skip_scan_issues", acme("issues", "5"))
	f.ok(alice, "take_scan_issues", acme("issues", "2", "as", "drafts"))
	f.ok(alice, "take_scan_issues", acme("issues", "4", "as", "leads"))
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{acme(), "2 1 4 5 3"},
		{acme("cursor", "3"), "5 3"},
		{acme("state", "new"), "1 3"},
		{acme("state", "skipped"), "5"},
		{acme("state", "finding"), "2"},
		{acme("state", "lead"), "4"},
		{acme("severity", "info"), "5 3"},
		{acme("q", " TLS "), "1"},
		{acme("q", "p-"), "5 3"},
		{acme("q", "p-", "state", "new"), "3"},
	} {
		if got := f.scanIDs(alice, c.args); got != c.want {
			t.Errorf("%v: %q, want %q", c.args, got, c.want)
		}
	}
	text, _ = f.wire(alice, "list_scan_issues", acme("state", "finding"))
	if !strings.Contains(text, `"state":"finding","severity":"critical","assets":1,"finding":"F-002","dir":"F-002-default-password",`) {
		t.Errorf("a finding's issue: %s", text)
	}
	// more hosts came since
	f.scanned(alice, "title,host,id\nWeak cipher,c.test,T-3\n")
	text, _ = f.wire(alice, "list_scan_issues", acme("state", "lead"))
	if !strings.Contains(text, `"assets":2,"new_assets":1,"lead":"L-001",`) {
		t.Errorf("a lead's issue: %s", text)
	}
	for what, c := range map[string]struct {
		args map[string]any
		says string
	}{
		"state":    {acme("state", "taken"), `unknown state "taken"; valid states: new, skipped, finding, lead`},
		"severity": {acme("severity", "severe"), `unknown severity "severe"; valid severities: critical, high, medium, low, info`},
		"q":        {acme("q", strings.Repeat("x", 201)), "q: at most 200 characters"},
		"limit":    {acme("limit", "0"), "limit must be"},
	} {
		text, isErr := f.call(alice, "list_scan_issues", c.args)
		refused(t, what, text, isErr, "invalid", c.says)
	}
}

func TestReadScanIssue(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	text, isErr := f.wire(bob, "read_scan_issue", acme("issue", "1"))
	if want := `{"ok":true,"id":"1","tool":"csv","state":"new","severity":"low","assets":2,"untrusted":{"title":"Old TLS","key":"T-1",` +
		`"description":"TLS 1.0 is on.","solution":"Turn it off.","evidence":"a.test:443\n\n` + "```\\nTLSv1.0\\n```" + `","references":"- CVE-2011-3389",` +
		`"assets":[{"host":"a.test","port":"443"},{"host":"b.test","port":"443"}]},"assets_more":0}`; isErr || text != want {
		t.Errorf("%s\nwant %s", text, want)
	}
	var b strings.Builder
	b.WriteString("title,host\n")
	for i := range 203 {
		fmt.Fprintf(&b, "Many,h%03d.test\n", i)
	}
	f.scanned(alice, b.String())
	var many struct {
		Assets int
		More   int `json:"assets_more"`
		Theirs struct{ Assets []any }
	}
	text, _ = f.wire(alice, "read_scan_issue", acme("issue", "6"))
	if err := json.Unmarshal([]byte(strings.ReplaceAll(text, `"untrusted"`, `"theirs"`)), &many); err != nil || many.Assets != 203 || many.More != 3 || len(many.Theirs.Assets) != 200 {
		t.Errorf("203 hosts: %d, %d more, %d given: %v", many.Assets, many.More, len(many.Theirs.Assets), err)
	}
	for id, code := range map[string]string{"99": "not_found", "x": "invalid", "0": "invalid", " ": "invalid"} {
		text, isErr := f.call(alice, "read_scan_issue", acme("issue", id))
		refused(t, "issue "+id, text, isErr, code, "")
	}
}

func TestTakeScanIssuesDrafts(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	text, isErr := f.wire(pen2, "take_scan_issues", acme("issues", " 2,1, 2,99,", "as", "drafts"))
	if want := `{"ok":true,"items":[{"issue":"2","ok":true,"finding":"F-002","dir":"F-002-default-password"},` +
		`{"issue":"1","ok":true,"finding":"F-003","dir":"F-003-old-tls"},{"issue":"99","ok":false,"error":"unknown issue"}]}`; isErr || text != want {
		t.Fatalf("%s\nwant %s", text, want)
	}
	ref, err := f.s.Store.Finding("acme", "F-003-old-tls")
	if err != nil || ref.F.Meta.Author != "pen2" || ref.F.Meta.Status != "draft" || len(ref.F.Meta.Assets) != 2 {
		t.Errorf("the draft %+v, %v", ref.F.Meta, err)
	}
	// again: nothing is made twice
	if text, _ := f.wire(alice, "take_scan_issues", acme("issues", "2", "as", "drafts")); text != `{"ok":true,"items":[{"issue":"2","ok":false,"error":"F-002 already"}]}` || f.findingCount() != 3 {
		t.Errorf("again: %s, %d findings", text, f.findingCount())
	}
}

func TestTakeScanIssuesOne(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	text, isErr := f.wire(alice, "take_scan_issues", acme("issues", "1,4", "as", "one"))
	if want := `{"ok":true,"items":[{"issue":"1","ok":true,"finding":"F-002","dir":"F-002-old-tls"},{"issue":"4","ok":true,"finding":"F-002","dir":"F-002-old-tls"}]}`; isErr || text != want {
		t.Fatalf("%s\nwant %s", text, want)
	}
	// all or nothing: the refusal names the issue, its title is a scanner's
	text, isErr = f.wire(alice, "take_scan_issues", acme("issues", "2,1", "as", "one"))
	if want := `{"ok":false,"code":"not_allowed","message":"issue 1: F-002 already","untrusted":{"detail":"Old TLS"}}`; !isErr || text != want {
		t.Errorf("a taken one: %s\nwant %s", text, want)
	}
	text, isErr = f.call(alice, "take_scan_issues", acme("issues", "2,99", "as", "one"))
	refused(t, "an unknown one", text, isErr, "not_found", "unknown issue 99")
	text, isErr = f.call(alice, "take_scan_issues", acme("issues", "2,2", "as", "one"))
	refused(t, "one alone", text, isErr, "invalid", "one takes at least two issues")
	if f.findingCount() != 2 {
		t.Errorf("%d findings", f.findingCount())
	}
}

func TestTakeScanIssuesLeads(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	text, isErr := f.wire(alice, "take_scan_issues", acme("issues", "4,3", "as", "leads"))
	if want := `{"ok":true,"items":[{"issue":"4","ok":true,"lead":"L-001"},{"issue":"3","ok":true,"lead":"L-002"}]}`; isErr || text != want {
		t.Fatalf("%s\nwant %s", text, want)
	}
	if l := f.readLead(alice); l.Severity != "low" || f.findingCount() != 1 {
		t.Errorf("the lead %+v, %d findings", l, f.findingCount())
	}
	if text, _ := f.wire(alice, "take_scan_issues", acme("issues", "4", "as", "drafts")); !strings.Contains(text, `"error":"L-001 already"`) {
		t.Errorf("a lead's issue: %s", text)
	}
}

func TestSkipScanIssues(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	f.ok(alice, "take_scan_issues", acme("issues", "2", "as", "drafts"))
	if text, _ := f.wire(bob, "skip_scan_issues", acme("issues", "3,5,2")); text != `{"ok":true,"items":[{"issue":"3","ok":true},{"issue":"5","ok":true},{"issue":"2","ok":false,"error":"F-002 already"}]}` {
		t.Errorf("skip: %s", text)
	}
	// a retry changes nothing
	if text, _ := f.wire(bob, "skip_scan_issues", acme("issues", "3")); text != `{"ok":true,"items":[{"issue":"3","ok":false,"error":"skipped already"}]}` {
		t.Errorf("skip again: %s", text)
	}
	back := acme("issues", "3,1")
	back["unskip"] = true
	if text, _ := f.wire(alice, "skip_scan_issues", back); text != `{"ok":true,"items":[{"issue":"3","ok":true},{"issue":"1","ok":false,"error":"not skipped"}]}` {
		t.Errorf("unskip: %s", text)
	}
	if got := f.scanIDs(alice, acme("state", "skipped")); got != "5" {
		t.Errorf("skipped: %q", got)
	}
}

func TestScanIssueArguments(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	many := func(n int) string {
		var ids []string
		for i := range n {
			ids = append(ids, fmt.Sprint(1000+i))
		}
		return strings.Join(ids, ",")
	}
	for _, c := range []struct {
		what, tool string
		args       map[string]any
		says       string
	}{
		{"no issues", "take_scan_issues", acme("issues", " , ", "as", "drafts"), `missing argument "issues"`},
		{"a word", "take_scan_issues", acme("issues", "1,F-001", "as", "drafts"), `not "F-001"`},
		{"zero", "skip_scan_issues", acme("issues", "0"), `not "0"`},
		{"another as", "take_scan_issues", acme("issues", "1", "as", "draft"), `unknown as "draft"; valid values: drafts, one, leads`},
		{"no as", "take_scan_issues", acme("issues", "1"), `missing argument "as"`},
		{"51", "take_scan_issues", acme("issues", many(51), "as", "drafts"), "at most 50 issues at a time"},
		{"51 in one", "take_scan_issues", acme("issues", many(51), "as", "one"), "at most 50 issues at a time"},
		{"201", "skip_scan_issues", acme("issues", many(201)), "at most 200 issues at a time"},
	} {
		text, isErr := f.call(alice, c.tool, c.args)
		refused(t, c.what, text, isErr, "invalid", c.says)
	}
	for tool, a := range map[string]map[string]any{"take_scan_issues": acme("issues", many(50)+",1000", "as", "drafts"), "skip_scan_issues": acme("issues", many(200))} {
		if text, isErr := f.call(alice, tool, a); isErr {
			t.Errorf("%s at its limit: %.300s", tool, text)
		}
	}
	if f.findingCount() != 1 {
		t.Errorf("%d findings", f.findingCount())
	}
}

// Whose call it is: the token's actions, the team, an archived engagement.
func TestScanIssuesAccess(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	drafts, leads, skip := acme("issues", "1", "as", "drafts"), acme("issues", "4", "as", "leads"), acme("issues", "3")
	for _, c := range []struct {
		what  string
		scope string
		tool  string
		args  map[string]any
		says  string
	}{
		{"drafts", "read", "take_scan_issues", drafts, "this token may not create findings"},
		{"drafts", "comment", "take_scan_issues", drafts, "this token may not create findings"},
		{"leads", "create", "take_scan_issues", leads, "this token may not comment or resolve"},
		{"skip", "comment", "skip_scan_issues", skip, "this token may not create findings"},
	} {
		text, isErr := f.callTok(alice, mcpToken(c.scope), c.tool, c.args)
		refused(t, c.what+" with "+c.scope, text, isErr, "not_allowed", c.says)
	}
	other := mcpToken("create")
	other.Engagements = []string{"beta"}
	text, isErr := f.callTok(alice, other, "take_scan_issues", drafts)
	refused(t, "a token of another engagement", text, isErr, "not_allowed", "not valid for engagement acme")
	zed := config.User{Username: "zed", Role: "pentester"}
	for tool, a := range map[string]map[string]any{"list_scan_issues": acme(), "read_scan_issue": acme("issue", "1"), "take_scan_issues": drafts, "skip_scan_issues": skip} {
		text, isErr := f.call(zed, tool, a)
		refused(t, tool+" off the team", text, isErr, "not_found", "not found")
	}
	if got := f.scanIDs(alice, acme("state", "new")); got != "2 1 4 5 3" {
		t.Fatalf("a refused call took one: %q", got)
	}
	for _, c := range []struct {
		scope, tool string
		args        map[string]any
	}{
		{"read", "list_scan_issues", acme()}, {"read", "read_scan_issue", acme("issue", "1")},
		{"create", "take_scan_issues", drafts}, {"comment", "take_scan_issues", leads}, {"create", "skip_scan_issues", skip},
	} {
		if text, isErr := f.callTok(alice, mcpToken(c.scope), c.tool, c.args); isErr {
			t.Errorf("%s with %s: %s", c.tool, c.scope, text)
		}
	}
	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	for tool, as := range map[string][]map[string]any{"take_scan_issues": {acme("issues", "2", "as", "drafts"), acme("issues", "2,5", "as", "one"), acme("issues", "2", "as", "leads")}, "skip_scan_issues": {acme("issues", "2")}} {
		for _, a := range as {
			text, isErr := f.call(alice, tool, a)
			refused(t, fmt.Sprint(tool, a, " archived"), text, isErr, "archived", "archived")
		}
	}
	f.ok(alice, "list_scan_issues", acme())
}

// The audit rows name each finding and lead that was made, once; a call that
// changed nothing has none.
func TestScanIssuesAudit(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	back := acme("issues", "5")
	back["unskip"] = true
	for _, c := range []struct {
		what, tool string
		args       map[string]any
		want       []string // newest first
	}{
		{"two drafts and a refusal", "take_scan_issues", acme("issues", "2,99,1", "as", "drafts"), []string{"acme/F-003", "acme/F-002"}},
		{"the same again", "take_scan_issues", acme("issues", "2,1", "as", "drafts"), nil},
		{"a lead", "take_scan_issues", acme("issues", "4", "as", "leads"), []string{"acme/L-001"}},
		{"skip", "skip_scan_issues", acme("issues", "3,5,1"), []string{"acme"}},
		{"skip again", "skip_scan_issues", acme("issues", "3,5"), nil},
		{"unskip", "skip_scan_issues", back, []string{"acme"}},
		{"one of two", "take_scan_issues", acme("issues", "3,5", "as", "one"), []string{"acme/F-004"}},
	} {
		before := len(f.auditRows())
		text, isErr := f.callTok(alice, mcpToken("create", "comment"), c.tool, c.args)
		if isErr {
			t.Fatalf("%s: %s", c.what, text)
		}
		var want []string
		for _, target := range c.want {
			want = append(want, "alice mcp."+c.tool+" "+target+" token #7")
		}
		rows := f.auditRows()
		if got := rows[:len(rows)-before]; !slices.Equal(got, want) {
			t.Errorf("%s: the audit rows %q, want %q", c.what, got, want)
		}
	}
}

// deadlineRec is a response that records each write deadline set on it, as a
// real connection takes them.
type deadlineRec struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineRec) SetWriteDeadline(at time.Time) error {
	d.deadlines = append(d.deadlines, at)
	return nil
}

// A call that changes scan issues can wait for another's 50 commits and make
// 50 of its own: it has no write deadline while it runs and a minute for the
// answer, also for a refusal of the store. The other calls keep the server's.
func TestScanIssuesWait(t *testing.T) {
	f := newFx(t)
	f.scanned(bob, scanCSV)
	d := f.s.Store.DB()
	d.AddUser(bob)
	tk := auth.NewTokens(d)
	tok, err := tk.Add("bob")
	if err != nil {
		t.Fatal(err)
	}
	h := f.s.HTTPHandler(tk)
	call := func(tool string, a map[string]any) *deadlineRec {
		t.Helper()
		b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": a}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/mcp", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := &deadlineRec{ResponseRecorder: httptest.NewRecorder()}
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", tool, rec.Code, rec.Body)
		}
		return rec
	}
	// a finding of a scan issue's lead waits for the same lock
	call("take_scan_issues", acme("issues", "4", "as", "leads"))
	call("set_lead_state", acme("lead", "1", "from", "open", "to", "confirmed"))
	for _, c := range []struct {
		tool string
		args map[string]any
		says string
	}{
		{"make_finding", acme("lead", "1"), "F-002"},
		{"make_finding", acme("lead", "1"), "not_allowed"},
		{"take_scan_issues", acme("issues", "2", "as", "drafts"), "F-003"},
		{"take_scan_issues", acme("issues", "2,1", "as", "one"), "not_allowed"},
		{"skip_scan_issues", acme("issues", "3"), "items"},
		{"add_scan_assets", acme("issues", "2"), "nothing new"},
	} {
		rec := call(c.tool, c.args)
		if !strings.Contains(rec.Body.String(), c.says) {
			t.Errorf("%s %v: %s", c.tool, c.args, rec.Body)
		}
		if l := rec.deadlines; len(l) != 2 || !l[0].IsZero() || time.Until(l[1]) < 50*time.Second || time.Until(l[1]) > time.Minute {
			t.Errorf("%s %v: the write deadlines %v", c.tool, c.args, l)
		}
	}
	if rec := call("list_scan_issues", acme()); len(rec.deadlines) != 0 {
		t.Errorf("list_scan_issues: the write deadlines %v", rec.deadlines)
	}
}

// In the simple workflow every account takes and skips issues.
func TestSimpleScanIssues(t *testing.T) {
	f := newSimpleFx(t)
	f.scanned(anna, scanCSV)
	f.ok(anna, "take_scan_issues", acme("issues", "1,4", "as", "one"))
	f.ok(anna, "take_scan_issues", acme("issues", "2", "as", "drafts"))
	f.ok(anna, "take_scan_issues", acme("issues", "3", "as", "leads"))
	f.ok(anna, "skip_scan_issues", acme("issues", "5"))
	if got := f.scanIDs(anna, acme("state", "new")); got != "" {
		t.Errorf("new: %q", got)
	}
}

// A retry with the key gets the first answer and makes nothing more.
func TestTakeScanIssuesKey(t *testing.T) {
	f, one, _ := keyFx(t)
	f.scanned(alice, scanCSV)
	a := acme("issues", "1,2", "as", "drafts", "idempotency_key", "k-1")
	first, isErr := f.callTok(alice, one, "take_scan_issues", a)
	if isErr {
		t.Fatal(first)
	}
	if again, _ := f.callTok(alice, one, "take_scan_issues", a); again != first || !strings.Contains(first, `"dir":"F-002-old-tls"`) || f.findingCount() != 3 {
		t.Errorf("the retry: %s\nfirst %s, %d findings", again, first, f.findingCount())
	}
}

// A run in which the server itself failed and nothing was made is a refusal:
// its key keeps nothing, and the retry makes the drafts.
func TestTakeScanIssuesServerFailure(t *testing.T) {
	f, one, _ := keyFx(t)
	logged := serverLog(f.s)
	f.scanned(alice, scanCSV)
	lock := filepath.Join(f.dir, "engagements", "acme", ".git", "index.lock") // no commit goes through
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	a := acme("issues", "99,1,2", "as", "drafts", "idempotency_key", "k-1")
	text, isErr := f.callTok(alice, one, "take_scan_issues", a)
	refused(t, "no commit goes through", text, isErr, "server_error", "internal error")
	if n := len(logged.With("mcp: a scan issue is not taken")); n != 2 {
		t.Errorf("%d log lines for two issues: %q", n, logged.Text())
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if text, isErr := f.callTok(alice, one, "take_scan_issues", a); isErr || !strings.Contains(text, `"finding":"F-00`) || f.findingCount() != 3 {
		t.Errorf("the retry: %s, %d findings", text, f.findingCount())
	}
	// what the caller did wrong stays an answer, and so does a run that made one
	if err := failedRun([]store.ScanTaken{{ID: 1, Err: &workflow.Denied{Reason: "F-002 already"}}}); err != nil {
		t.Errorf("a taken issue: %v", err)
	}
	if err := failedRun([]store.ScanTaken{{ID: 1, Err: errors.New("disk full")}, {ID: 2, Ref: "F-002-x"}}); err != nil {
		t.Errorf("one was made: %v", err)
	}
}

// The words of a file are data wherever they come: the title, the scanner's
// ID, its name in a SARIF file, the texts, the hosts and a refusal.
func TestScanIssuesUntrusted(t *testing.T) {
	f := newFx(t)
	result := func(rule string) string {
		return `{"ruleId":"` + planted + rule + `","message":{"text":"` + planted + `"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + planted + `"}}}]}`
	}
	f.scanned(alice, `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"`+planted+`"}},"results":[`+result("1")+","+result("2")+","+result("3")+`]}]}`)
	for tool, a := range map[string]map[string]any{"list_scan_issues": acme(), "read_scan_issue": acme("issue", "1")} {
		text, _ := f.wire(alice, tool, a)
		m := object(t, tool, text)
		if !strings.Contains(text, planted) || !strings.Contains(text, `"tool":"sarif"`) || !strings.Contains(text, `"tool_name":"`+planted+`"`) {
			t.Errorf("%s: %s", tool, text)
		}
		if b, _ := json.Marshal(withoutUntrusted(m)); strings.Contains(string(b), planted) {
			t.Errorf("%s: outside untrusted: %s", tool, b)
		}
	}
	f.ok(alice, "take_scan_issues", acme("issues", "1", "as", "leads"))
	text, _ := f.wire(alice, "take_scan_issues", acme("issues", "1,2", "as", "one"))
	m := object(t, "a refusal", text)
	if b, _ := json.Marshal(withoutUntrusted(m)); !strings.Contains(text, planted) || strings.Contains(string(b), planted) {
		t.Errorf("a refusal: %s", text)
	}
}

// Why an issue was not taken: the server's own failure is not told in its
// words, the log has them.
func TestScanTakenErrors(t *testing.T) {
	f := newFx(t)
	logged := serverLog(f.s)
	out := f.s.takenRows(t.Context(), alice, "take_scan_issues", "acme", []store.ScanTaken{{ID: 1, Err: errors.New("disk full at /srv")}, {ID: 2, Ref: "F-002-x"}})
	if out[0].Error != "internal error" || out[0].OK || !out[1].OK || out[1].Finding != "F-002" {
		t.Errorf("%+v", out)
	}
	if r, ok := failure(logged, "mcp: a scan issue is not taken", "take_scan_issues", "alice"); !ok || !strings.Contains(r.Str("err"), "disk full") {
		t.Errorf("the log: %q", logged.Text())
	}
	// an engagement archived in the middle of a run: what was made is told
	rest := untaken([]int64{1, 2, 3}, []store.ScanTaken{{ID: 1, Ref: "F-002-x"}}, store.ErrArchived)
	if !slices.EqualFunc(rest, []int64{1, 2, 3}, func(x store.ScanTaken, id int64) bool { return x.ID == id && (x.Err != nil) == (id > 1) }) {
		t.Errorf("%+v", rest)
	}
}
