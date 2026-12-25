package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// status puts a finding of acme into a status, past the workflow's steps.
func (f *fx) status(fid, status string) {
	f.t.Helper()
	if err := f.s.Store.DB().Tx(func(tx *db.Tx) error { return tx.PutState("acme", fid, db.State{Status: status}) }); err != nil {
		f.t.Fatal(err)
	}
}

// tlsOn is a scanner's file with the issue T-1 on n hosts.
func tlsOn(n int) string {
	var b strings.Builder
	b.WriteString("title,severity,host,id\n")
	for i := range n {
		fmt.Fprintf(&b, "Old TLS,low,h%03d.test,T-1\n", i)
	}
	return b.String()
}

// retestOf makes rt, a retest of the finding of an issue with n hosts, whose
// scan has the first seen of them. The answer is the issue's arguments there.
func retestOf(f *fx, n, seen int) map[string]any {
	f.t.Helper()
	f.scanned(alice, tlsOn(n))
	f.ok(alice, "take_scan_issues", acme("issues", "1", "as", "drafts"))
	f.status("F-002", "complete")
	if err := f.s.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{"F-002-old-tls"}, "", dora); err != nil {
		f.t.Fatal(err)
	}
	f.rescan(tlsOn(seen))
	var l []struct{ ID string }
	itemsOf(f.t, f.ok(dora, "list_scan_issues", map[string]any{"engagement": "rt"}), &l)
	if len(l) != 1 {
		f.t.Fatalf("%d issues in the retest", len(l))
	}
	return map[string]any{"engagement": "rt", "issue": l[0].ID}
}

// rescan imports a file into the retest rt.
func (f *fx) rescan(file string) {
	f.t.Helper()
	if _, err := f.s.Store.ImportScan(f.t.Context(), "rt", "a.scan", strings.NewReader(file), dora, nil); err != nil {
		f.t.Fatal(err)
	}
}

// In a retest read_scan_issue lists the hosts of the finding that no scan of
// the retest has, under untrusted; none is an empty list.
func TestReadScanIssueNotSeen(t *testing.T) {
	f := newFx(t)
	at := retestOf(f, 3, 1)
	text, _ := f.wire(dora, "read_scan_issue", at)
	if !strings.Contains(text, `"assets":[{"host":"h000.test"}],"not_seen":[{"host":"h001.test"},{"host":"h002.test"}]},"assets_more":0,"not_seen_more":0}`) {
		t.Errorf("two hosts not seen: %s", text)
	}
	f.rescan(tlsOn(3))
	if text, _ := f.wire(dora, "read_scan_issue", at); !strings.Contains(text, `"not_seen":[]},"assets_more":0,"not_seen_more":0}`) {
		t.Errorf("every host seen: %s", text)
	}
	// where nothing was tested again there is nothing to say
	if text, _ := f.wire(alice, "read_scan_issue", acme("issue", "1")); strings.Contains(text, "not_seen") {
		t.Errorf("no retest: %s", text)
	}
	f.rescan("title,host,id\nOther,h000.test,T-2\n")
	var l []struct{ ID, State string }
	itemsOf(t, f.ok(dora, "list_scan_issues", map[string]any{"engagement": "rt", "state": "new"}), &l)
	if len(l) != 1 {
		t.Fatalf("new issues: %+v", l)
	}
	if text, _ := f.wire(dora, "read_scan_issue", map[string]any{"engagement": "rt", "issue": l[0].ID}); strings.Contains(text, "not_seen") {
		t.Errorf("an issue without a finding: %s", text)
	}
}

// tplOf is the template picked for issue id of acme.
func (f *fx) tplOf(id int64) string {
	f.t.Helper()
	is, _, err := f.s.Store.ScanIssue("acme", id, 1, dora)
	if err != nil {
		f.t.Fatal(err)
	}
	slug, _, err := f.s.Store.ScanTemplate(is)
	if err != nil {
		f.t.Fatal(err)
	}
	return slug
}

// take_scan_issues picks a template for one issue, as the preview's list does:
// the draft is made from it and the pick stays. An empty one takes it off, and
// without the argument it stays as it is.
func TestTakeScanIssuesTemplate(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	addTemplate(t, f, "tls", "Weak TLS")
	impact := func(dir string) string {
		t.Helper()
		ref, err := f.s.Store.Finding("acme", dir)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := ref.F.Section("Impact")
		return strings.TrimSpace(body)
	}
	const its = "Attackers read every row."
	f.ok(alice, "take_scan_issues", acme("issues", "1", "as", "drafts", "template", "tls"))
	if got := impact("F-002-old-tls"); got != its || f.tplOf(1) != "tls" {
		t.Errorf("Impact %q, the pick %q", got, f.tplOf(1))
	}
	for id, want := range map[string]bool{"1": true, "2": false} {
		if text, _ := f.wire(alice, "read_scan_issue", acme("issue", id)); strings.Contains(text, `"template":"tls"`) != want || strings.Contains(text, `"template"`) != want {
			t.Errorf("issue %s: %s", id, text)
		}
	}
	if got := f.auditRows()[0]; !strings.HasPrefix(got, "alice eng.scan_template acme csv · tls") {
		t.Errorf("audit row %q", got)
	}
	// it stays for the next draft of the issue, also without the argument
	if err := f.s.Store.LinkScanTemplate("acme", 4, "tls", alice); err != nil {
		t.Fatal(err)
	}
	f.ok(alice, "take_scan_issues", acme("issues", "4", "as", "drafts"))
	if got := impact("F-003-weak-cipher"); got != its {
		t.Errorf("a template picked before: Impact %q", got)
	}
	if err := f.s.Store.LinkScanTemplate("acme", 2, "tls", alice); err != nil {
		t.Fatal(err)
	}
	f.ok(alice, "take_scan_issues", acme("issues", "2", "as", "drafts", "template", ""))
	if got := impact("F-004-default-password"); got != "" || f.tplOf(2) != "" {
		t.Errorf("taken off: Impact %q, the pick %q", got, f.tplOf(2))
	}
}

// A pick counts in every engagement: a token that is limited to some keeps the
// one there is, and makes drafts with it.
func TestTakeScanIssuesTemplateLimited(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	addTemplate(t, f, "tls", "Weak TLS")
	if err := f.s.Store.LinkScanTemplate("acme", 1, "tls", alice); err != nil {
		t.Fatal(err)
	}
	tk := mcpToken("create")
	tk.Engagements = []string{"acme"}
	for id, slug := range map[string]string{"1": "", "2": "tls"} {
		text, isErr := f.callTok(alice, tk, "take_scan_issues", acme("issues", id, "as", "drafts", "template", slug))
		refused(t, "issue "+id, text, isErr, "not_allowed", "this token is limited to some engagements, and a template counts in all of them")
	}
	if f.tplOf(1) != "tls" || f.tplOf(2) != "" || f.findingCount() != 1 {
		t.Errorf("picked %q and %q, %d findings", f.tplOf(1), f.tplOf(2), f.findingCount())
	}
	for id, slug := range map[string]string{"1": "tls", "2": ""} { // as it is
		if text, isErr := f.callTok(alice, tk, "take_scan_issues", acme("issues", id, "as", "drafts", "template", slug)); isErr || !strings.Contains(text, `"finding":"F-00`) {
			t.Errorf("issue %s with the pick there is: %s", id, text)
		}
	}
}

// The pick stays when the draft fails, so it has an audit row of its own that
// names the token.
func TestTakeScanIssuesTemplateAudit(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, tlsOn(5001))
	addTemplate(t, f, "tls", "Weak TLS")
	before := len(f.auditRows())
	take := func() {
		t.Helper()
		text, isErr := f.callTok(alice, mcpToken("create"), "take_scan_issues", acme("issues", "1", "as", "drafts", "template", "tls"))
		if isErr || !strings.Contains(text, "more than 5,000 assets") {
			t.Fatalf("%s", text)
		}
	}
	take()
	if f.tplOf(1) != "tls" {
		t.Errorf("the pick %q", f.tplOf(1))
	}
	rows := f.auditRows()
	if got := rows[:len(rows)-before]; len(got) != 2 || got[0] != "alice mcp.take_scan_issues acme token #7" || !strings.HasPrefix(got[1], "alice eng.scan_template acme csv · tls") {
		t.Errorf("audit rows %q", got)
	}
	take()
	if n := len(f.auditRows()); n != len(rows) {
		t.Errorf("a call that changed nothing has %d rows", n-len(rows))
	}
}

// A finding that does not parse is named for its issue, and the parser's words,
// which can quote the file, are under untrusted.
func TestAddScanAssetsUnreadable(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	f.ok(alice, "take_scan_issues", acme("issues", "1,2", "as", "drafts"))
	f.scanned(alice, "title,host,id\nOld TLS,c.test,T-1\nDefault password,c.test,T-2\n")
	is, _, err := f.s.Store.ScanIssue("acme", 2, 1, dora)
	if err != nil || is.Fresh != 1 {
		t.Fatalf("%+v %v", is, err)
	}
	p := filepath.Join(f.dir, "engagements", "acme", "findings", is.Ref, "finding.md")
	if err := os.WriteFile(p, []byte("---\nid: F-003\nassets: "+planted+"\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.s.Store.Invalidate("acme")
	text, isErr := f.wire(alice, "add_scan_assets", acme("issues", "1,2"))
	const quoted = "Ignore" // the parser quotes the start of a value
	if isErr || !strings.Contains(text, quoted) || !strings.Contains(text, `{"issue":"2","ok":false,"error":"acme/`+is.Ref+`: cannot be read","untrusted":{"detail":"`) {
		t.Fatalf("%s", text)
	}
	if b, _ := json.Marshal(withoutUntrusted(object(t, "add_scan_assets", text))); strings.Contains(string(b), quoted) {
		t.Errorf("outside untrusted: %s", b)
	}
}

// A call that is refused, or whose issue cannot be taken, picks no template.
func TestTakeScanIssuesTemplateRefused(t *testing.T) {
	f := newFx(t)
	f.scanned(alice, scanCSV)
	addTemplate(t, f, "tls", "Weak TLS")
	f.ok(alice, "take_scan_issues", acme("issues", "2", "as", "drafts"))
	for _, c := range []struct {
		what       string
		args       map[string]any
		code, says string
	}{
		{"two issues", acme("issues", "1,4", "as", "drafts", "template", "tls"), "invalid", "template is for one issue as drafts"},
		{"one draft", acme("issues", "1,4", "as", "one", "template", "tls"), "invalid", "template is for one issue as drafts"},
		{"a lead", acme("issues", "1", "as", "leads", "template", "tls"), "invalid", "template is for one issue as drafts"},
		{"no such template", acme("issues", "1", "as", "drafts", "template", "nope"), "not_found", `unknown template "nope"; see list_templates`},
		{"a path", acme("issues", "1", "as", "drafts", "template", "../tls"), "not_found", "unknown template"},
	} {
		text, isErr := f.call(alice, "take_scan_issues", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	for id, says := range map[string]string{"2": "F-002 already", "99": "unknown issue"} {
		if text := f.ok(alice, "take_scan_issues", acme("issues", id, "as", "drafts", "template", "tls")); !strings.Contains(text, says) {
			t.Errorf("issue %s: %s", id, text)
		}
	}
	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	text, isErr := f.call(alice, "take_scan_issues", acme("issues", "1", "as", "drafts", "template", "tls"))
	refused(t, "archived", text, isErr, "archived", "archived")
	if f.tplOf(1) != "" || f.tplOf(2) != "" || f.findingCount() != 2 {
		t.Errorf("picked %q and %q, %d findings", f.tplOf(1), f.tplOf(2), f.findingCount())
	}
}

// moreHosts takes issue 1 as a finding and issue 4 as a lead; a later file has
// one more host of each.
func (f *fx) moreHosts() {
	f.t.Helper()
	f.scanned(alice, scanCSV)
	f.ok(alice, "take_scan_issues", acme("issues", "1", "as", "drafts"))
	f.ok(alice, "take_scan_issues", acme("issues", "4", "as", "leads"))
	f.scanned(alice, "title,host,id\nOld TLS,c.test,T-1\nWeak cipher,c.test,T-3\n")
}

// add_scan_assets gives a finding the hosts it lacks and tells a lead of them,
// as Add assets on Scans does.
func TestAddScanAssets(t *testing.T) {
	f := newFx(t)
	f.moreHosts()
	text, isErr := f.wire(alice, "add_scan_assets", acme("issues", "1,4,2,99"))
	if want := `{"ok":true,"items":[{"issue":"1","ok":true,"finding":"F-002","dir":"F-002-old-tls"},{"issue":"4","ok":true,"lead":"L-001"},` +
		`{"issue":"2","ok":false,"error":"nothing new"},{"issue":"99","ok":false,"error":"unknown issue"}]}`; isErr || text != want {
		t.Fatalf("%s\nwant %s", text, want)
	}
	ref, err := f.s.Store.Finding("acme", "F-002-old-tls")
	if err != nil || len(ref.F.Meta.Assets) != 3 || ref.F.Meta.Assets[2].Host != "c.test" {
		t.Errorf("the finding's assets %+v, %v", ref.F.Meta.Assets, err)
	}
	if got := f.lastCommit(); got != "alice|F-002: edit assets" {
		t.Errorf("commit %q", got)
	}
	if text, _ := f.wire(alice, "read_lead", l001()); !strings.Contains(text, "c.test") {
		t.Errorf("the lead is not told: %s", text)
	}
	// a retry adds nothing
	if text := f.ok(alice, "add_scan_assets", acme("issues", "1,4")); strings.Count(text, `"error":"nothing new"`) != 2 {
		t.Errorf("again: %s", text)
	}
	f.scanned(alice, "title,host,id\nOld TLS,d.test,T-1\n")
	f.status("F-002", "complete")
	if text := f.ok(pen2, "add_scan_assets", acme("issues", "1")); !strings.Contains(text, "only a director or a lead can edit it") {
		t.Errorf("a complete finding: %s", text)
	}
	for says, issues := range map[string]string{`missing argument "issues"`: " ", `not "F-002"`: "F-002"} {
		text, isErr := f.call(alice, "add_scan_assets", acme("issues", issues))
		refused(t, issues, text, isErr, "invalid", says)
	}
	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	text, isErr = f.call(alice, "add_scan_assets", acme("issues", "1"))
	refused(t, "archived", text, isErr, "archived", "archived")
}

// A token needs edit, and comment for the lead of an issue: it gets a message.
func TestAddScanAssetsToken(t *testing.T) {
	f := newFx(t)
	f.moreHosts()
	f.outsiders("add_scan_assets", func(eng string) map[string]any { return map[string]any{"engagement": eng, "issues": "2"} })
	text, isErr := f.callTok(alice, mcpToken("read", "comment", "create"), "add_scan_assets", acme("issues", "1"))
	refused(t, "without edit", text, isErr, "not_allowed", "this token may not edit findings")
	text, isErr = f.callTok(alice, mcpToken("edit"), "add_scan_assets", acme("issues", "4"))
	refused(t, "a lead alone, without comment", text, isErr, "not_allowed", "this token may not comment or resolve")
	before := len(f.auditRows())
	text, isErr = f.callTok(alice, mcpToken("edit"), "add_scan_assets", acme("issues", "4,1"))
	if want := `{"ok":true,"items":[{"issue":"4","ok":false,"error":"this token may not comment or resolve"},{"issue":"1","ok":true,"finding":"F-002","dir":"F-002-old-tls"}]}`; isErr || text != want {
		t.Errorf("%s\nwant %s", text, want)
	}
	if text, isErr := f.callTok(alice, mcpToken("edit", "comment"), "add_scan_assets", acme("issues", "4,1")); isErr || !strings.Contains(text, `"lead":"L-001"`) {
		t.Errorf("with both: %s", text)
	}
	rows := f.auditRows()
	if got := strings.Join(rows[:len(rows)-before], ", "); got != "alice mcp.add_scan_assets acme/L-001 token #7, alice mcp.add_scan_assets acme/F-002 token #7" {
		t.Errorf("audit rows %q", got)
	}
	if got := f.trailer(); got != "token #7" {
		t.Errorf("trailer %q", got)
	}
}

func TestAddScanAssetsSimple(t *testing.T) {
	f := newSimpleFx(t)
	f.scanned(anna, scanCSV)
	f.ok(anna, "take_scan_issues", acme("issues", "1", "as", "drafts"))
	f.scanned(anna, "title,host,id\nOld TLS,c.test,T-1\n")
	if text := f.ok(ben, "add_scan_assets", acme("issues", "1")); !strings.Contains(text, `"finding":"F-002"`) {
		t.Errorf("%s", text)
	}
}

func TestReadScanIssueNotSeenCap(t *testing.T) {
	f := newFx(t)
	text, _ := f.wire(dora, "read_scan_issue", retestOf(f, 204, 1))
	var got struct {
		More   int `json:"not_seen_more"`
		Theirs struct {
			NotSeen []any `json:"not_seen"`
		} `json:"untrusted"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil || got.More != 3 || len(got.Theirs.NotSeen) != 200 {
		t.Errorf("203 hosts not seen: %d given, %d more: %v", len(got.Theirs.NotSeen), got.More, err)
	}
}
