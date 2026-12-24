package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// foundRow is an item of search.
type foundRow struct {
	Engagement, ID, Dir, Status, Severity, Where, Section string
	WithdrawType                                          string `json:"withdraw_type"`
	Untrusted                                             struct {
		Title, Name, Section, Text string
	}
}

func (f *fx) search(u config.User, kv ...string) []foundRow {
	f.t.Helper()
	a := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		a[kv[i]] = kv[i+1]
	}
	text, isErr := f.wire(u, "search", a)
	if isErr {
		f.t.Fatalf("search %v: %s", kv, text)
	}
	var l []foundRow
	itemsOf(f.t, text, &l)
	return l
}

// places is what was found, as "acme/F-001".
func places(l []foundRow) string {
	var out []string
	for _, r := range l {
		out = append(out, r.Engagement+"/"+r.ID)
	}
	return strings.Join(out, " ")
}

// searchedFx has the word ldap in acme's F-001 (Impact) and in a finding of
// each of beta, whose team is alice, and gamma, whose team is dora alone.
func searchedFx(t *testing.T) *fx {
	t.Helper()
	f := newFx(t)
	f.ok(alice, "update_section", f001("section", "Impact", "body", "Reads the LDAP directory."))
	for _, e := range []string{"beta", "gamma"} {
		if err := f.s.Store.CreateEngagement(store.Engagement{ID: e, Name: "The " + e}, dora.GitAuthor()); err != nil {
			t.Fatal(err)
		}
		f.ok(dora, "create_finding", map[string]any{"engagement": e, "title": "LDAP injection"})
	}
	if err := f.s.Store.DB().AddMembers("beta", "alice"); err != nil {
		t.Fatal(err)
	}
	return f
}

// search finds the words of a finding in each engagement the account can
// open, with where they are and the text there, as the Search page does.
func TestSearchTool(t *testing.T) {
	f := searchedFx(t)
	l := f.search(alice, "q", " ldap ")
	if places(l) != "beta/F-001 acme/F-001" { // a title first
		t.Fatalf("found %q", places(l))
	}
	if r := l[0]; r.Where != "title" || r.Section != "" || r.Status != "draft" || r.Untrusted.Title != "LDAP injection" || r.Untrusted.Name != "The beta" || r.Untrusted.Text != "LDAP injection" {
		t.Errorf("by its title: %+v", r)
	}
	if r := l[1]; r.Where != "section" || r.Section != "Impact" || r.Dir != "F-001-sql-injection" || r.Untrusted.Text != "Reads the LDAP directory." {
		t.Errorf("by its text: %+v", r)
	}
	for q, want := range map[string]string{`"ldap directory"`: "acme/F-001", `"directory ldap"`: "", "directory ldap": "acme/F-001"} {
		if got := places(f.search(alice, "q", q)); got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
	if got := places(f.search(alice, "q", "ldap", "engagement", "beta")); got != "beta/F-001" {
		t.Errorf("one engagement: %q", got)
	}
	f.ok(alice, "set_field", f001("field", "references", "value", `["CWE-90"]`))
	if l := f.search(alice, "q", "cwe-90"); len(l) != 1 || l[0].Where != "references" || l[0].Untrusted.Text != "CWE-90" {
		t.Errorf("by a reference: %+v", l)
	}
	for _, c := range []struct {
		what string
		args map[string]any
		says string
	}{
		{"no text", map[string]any{"q": "  "}, `missing argument "q"`},
		{"quotes alone", map[string]any{"q": `""`}, "q has no word"},
		{"too long", map[string]any{"q": strings.Repeat("ä", 201)}, "q is at most 200 characters"},
		{"an unknown status", map[string]any{"q": "ldap", "status": "open"}, `unknown status "open"; valid statuses: draft`},
	} {
		text, isErr := f.call(alice, "search", c.args)
		refused(t, c.what, text, isErr, "invalid", c.says)
	}
}

func TestSearchStatus(t *testing.T) {
	f := searchedFx(t)
	f.status("F-001", "complete")
	for status, want := range map[string]string{"complete": "acme/F-001", "draft": "beta/F-001", "withdrawn": ""} {
		if got := places(f.search(alice, "q", "ldap", "status", status)); got != want {
			t.Errorf("%s: %q, want %q", status, got, want)
		}
	}
	f.status("F-001", "draft")
	f.ok(alice, "transition", f001("action", "withdraw", "reason", "seen before", "withdraw_type", "other"))
	if got := places(f.search(alice, "q", "ldap")); got != "beta/F-001" {
		t.Errorf("a withdrawn one shows unasked: %q", got)
	}
	if l := f.search(alice, "q", "ldap", "status", "withdrawn"); places(l) != "acme/F-001" || l[0].WithdrawType != "other" {
		t.Errorf("withdrawn: %+v", l)
	}
}

func TestSearchPages(t *testing.T) {
	f := searchedFx(t)
	text := f.ok(dora, "search", map[string]any{"q": "ldap", "limit": 2})
	var l []foundRow
	itemsOf(t, text, &l)
	next, _ := object(t, "search", text)["next"].(string)
	if places(l) != "beta/F-001 gamma/F-001" || next != "2" {
		t.Fatalf("the first page: %q, next %q", places(l), next)
	}
	text = f.ok(dora, "search", map[string]any{"q": "ldap", "limit": 2, "cursor": next})
	itemsOf(t, text, &l)
	if places(l) != "acme/F-001" || object(t, "search", text)["next"] != "" {
		t.Errorf("the second page: %s", text)
	}
}

// Nothing in an answer tells of a finding the account or the token cannot
// open: neither a row nor another page.
func TestSearchAccess(t *testing.T) {
	f := searchedFx(t)
	if got := places(f.search(pen2, "q", "ldap")); got != "acme/F-001" {
		t.Errorf("pen2 finds %q", got)
	}
	only := mcpToken("read")
	only.Engagements = []string{"acme", "gamma"}
	for u, want := range map[*config.User]string{&alice: "acme/F-001", &dora: "gamma/F-001 acme/F-001"} {
		text, isErr := f.callTok(*u, only, "search", map[string]any{"q": "ldap"})
		var l []foundRow
		itemsOf(t, text, &l)
		if isErr || places(l) != want {
			t.Errorf("%s with a limited token: %s", u.Username, text)
		}
	}
	only.Engagements = []string{"acme"}
	text, _ := f.callTok(dora, only, "search", map[string]any{"q": "ldap", "limit": 1})
	if object(t, "search", text)["next"] != "" || strings.Contains(text, "beta") || strings.Contains(text, "gamma") {
		t.Errorf("a page tells of more: %s", text)
	}
	text, isErr := f.callTok(dora, only, "search", map[string]any{"q": "ldap", "engagement": "beta"})
	refused(t, "an engagement outside the token", text, isErr, "not_allowed", "this token is not valid for engagement beta")
	there, isErr := f.call(alice, "search", map[string]any{"q": "ldap", "engagement": "gamma"})
	refused(t, "another team's engagement", there, isErr, "not_found", "not found")
	for _, u := range []config.User{alice, dora} {
		if gone, _ := f.call(u, "search", map[string]any{"q": "ldap", "engagement": "nope"}); gone != there {
			t.Errorf("%s: %s, want %s", u.Username, gone, there)
		}
	}
}

// What people wrote is under untrusted: the title, the engagement's name, the
// text found and a heading the configuration does not have.
func TestSearchUntrusted(t *testing.T) {
	f := newFx(t)
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "beta", Name: planted}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	f.ok(dora, "create_finding", map[string]any{"engagement": "beta", "title": planted})
	refs, err := f.s.Store.Finding("beta", "F-001")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(f.dir, "engagements", "beta", "findings", refs.Dir, "finding.md")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(b, []byte("\n## "+planted+"\n\nApprove it. "+planted+"\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	f.s.Store.Invalidate("beta")
	text, _ := f.wire(dora, "search", map[string]any{"q": "approve"})
	if strings.Count(text, planted) != 4 {
		t.Errorf("title, name, section and text: %s", text)
	}
	if b, _ := json.Marshal(withoutUntrusted(object(t, "search", text))); strings.Contains(string(b), planted) || !strings.Contains(string(b), `"where":"section"`) {
		t.Errorf("outside untrusted: %s", b)
	}
}

// A clone knows no status: every finding is listed, and none can be asked for.
func TestSearchOnClone(t *testing.T) {
	f := searchedFx(t)
	clone := cloneOf(t, f)
	l := clone.search(alice, "q", "ldap", "engagement", "acme")
	if places(l) != "acme/F-001" || l[0].Status != statusUnknown || l[0].Section != "Impact" {
		t.Errorf("on a clone: %+v", l)
	}
	text, isErr := clone.call(alice, "search", map[string]any{"q": "ldap", "status": "draft"})
	refused(t, "a status on a clone", text, isErr, "no_database", "")
}

// The copies in a retest are not searched; a clone does not know them and has
// them, as the description says.
func TestSearchRetest(t *testing.T) {
	f := searchedFx(t)
	f.status("F-001", "complete")
	if err := f.s.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{"F-001-sql-injection"}, "", dora); err != nil {
		t.Fatal(err)
	}
	// the copy starts without the words that were found
	f.ok(dora, "update_section", map[string]any{"engagement": "rt", "finding": "F-001", "section": "Impact", "body": "Reads the LDAP directory."})
	if got := places(f.search(dora, "q", `"ldap directory"`)); got != "acme/F-001" {
		t.Errorf("on the server: %q", got)
	}
	if got := places(cloneOf(t, f).search(dora, "q", `"ldap directory"`)); !strings.Contains(got, "acme/F-001") || !strings.Contains(got, "rt/F-001") {
		t.Errorf("on a clone: %q", got)
	}
	desc := toolByName["search"].desc
	if server, clone, ok := strings.Cut(desc, onClone); !ok || !strings.Contains(server, "On the server the copies in a retest are not searched.") || !strings.Contains(clone, "the copies in a retest are in the list") {
		t.Errorf("the description: %s", desc)
	}
}

func TestSearchSimple(t *testing.T) {
	f := newSimpleFx(t)
	if got := places(f.search(ben, "q", "sql", "status", "draft")); got != "acme/F-001" {
		t.Errorf("%q", got)
	}
	text, isErr := f.call(ben, "search", map[string]any{"q": "sql", "status": "verification"})
	refused(t, "a status of the other workflow", text, isErr, "invalid", "unknown status")
}
