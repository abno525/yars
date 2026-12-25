package mcp

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
)

// coAuthorsRead are the co-authors read_finding and list_findings give for
// F-001 of acme, and the list's base.
func coAuthorsRead(t *testing.T, f *fx, u config.User) (read, listed []string, base string) {
	t.Helper()
	var rd struct {
		CoAuthors []string          `json:"co_authors"`
		Bases     map[string]string `json:"field_bases"`
	}
	json.Unmarshal([]byte(f.ok(u, "read_finding", f001())), &rd)
	var rows []struct {
		CoAuthors []string `json:"co_authors"`
	}
	itemsOf(t, f.ok(u, "list_findings", map[string]any{"engagement": "acme"}), &rows)
	if len(rows) != 1 {
		t.Fatalf("%d findings listed", len(rows))
	}
	return rd.CoAuthors, rows[0].CoAuthors, rd.Bases["co_authors"]
}

// set_field replaces the list by the website's rules; with a base it drops
// nobody who was added since.
func TestSetFieldCoAuthors(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, pen2, bob, dora)
	_, set := fieldFx(t, f, "acme")
	is := func(what string, want ...string) string {
		t.Helper()
		read, listed, base := coAuthorsRead(t, f, alice)
		if !slices.Equal(read, want) || !slices.Equal(listed, want) || base == "" {
			t.Fatalf("%s: read_finding %q, list_findings %q, base %q, want %q", what, read, listed, base, want)
		}
		return base
	}
	none := is("before")
	if out := f.ok(alice, "read_finding", f001()); strings.Contains(out, `"co_authors":[`) {
		t.Errorf("a list without a co-author: %s", out)
	}
	m, isErr := set(alice, "co_authors", " pen2 ", none)
	if base := is("one", "pen2"); isErr || m["base"] != base {
		t.Fatalf("the answer %v, read_finding's base %q", m, base)
	}
	if m, isErr := set(alice, "co_authors", "dora", none); !isErr || m["code"] != "conflict" || m["message"] != stale {
		t.Fatalf("the base of before: %v", m)
	}
	one := is("a stale base", "pen2")
	if m, isErr := set(pen2, "co_authors", "pen2,dora", one); !isErr || m["code"] != "not_allowed" || m["message"] != "not allowed: only the author, a director or a lead can change the co-authors" {
		t.Fatalf("a co-author: %v", m)
	}
	if m, isErr := set(alice, "co_authors", "pen2,zed", one); !isErr || m["message"] != "not allowed: zed is not an enabled account on this engagement's team" {
		t.Fatalf("no account: %v", m)
	}
	if m, isErr := set(alice, "co_authors", "alice", one); !isErr || m["code"] != "invalid" || m["message"] != "co_authors names the author" {
		t.Fatalf("the author: %v", m)
	}
	args := f001("field", "co_authors", "value", "")
	for _, scopes := range [][]string{{db.ScopeRead}, {"create"}} {
		if text, isErr := f.callTok(alice, db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: scopes}, "set_field", args); !isErr || !strings.Contains(text, "token") {
			t.Fatalf("a token for %v: %s", scopes, text)
		}
	}
	is("refused calls", "pen2")
	// a co-author may edit
	f.ok(pen2, "set_field", f001("field", "title", "value", "By the co-author"))
	if m, isErr := set(dora, "co_authors", "", ""); isErr {
		t.Fatalf("a director empties it: %v", m)
	}
	if is("emptied") != none {
		t.Error("the base of an empty list differs")
	}
}

// Everyone is a director in the simple workflow.
func TestSetFieldCoAuthorsSimple(t *testing.T) {
	f := newSimpleFx(t)
	f.accounts(anna, ben)
	_, set := fieldFx(t, f, "acme")
	if m, isErr := set(ben, "co_authors", "ben", ""); isErr {
		t.Fatalf("%v", m)
	}
	if read, _, base := coAuthorsRead(t, f, anna); !slices.Equal(read, []string{"ben"}) || base == "" {
		t.Fatalf("%q, base %q", read, base)
	}
}

// A clone knows no accounts: the push is asked.
func TestSetFieldCoAuthorsClone(t *testing.T) {
	c := cloneOf(t, newFx(t))
	_, set := fieldFx(t, c, "acme")
	_, _, base := coAuthorsRead(t, c, alice)
	if m, isErr := set(alice, "co_authors", "pen2, zed", base); isErr {
		t.Fatalf("%v", m)
	}
	if read, listed, _ := coAuthorsRead(t, c, alice); !slices.Equal(read, []string{"pen2", "zed"}) || !slices.Equal(listed, read) {
		t.Fatalf("read_finding %q, list_findings %q", read, listed)
	}
	if m, isErr := set(alice, "co_authors", "", base); !isErr || m["code"] != "conflict" {
		t.Fatalf("the base of before: %v", m)
	}
}

// 1.0 kept any co_authors key: a text in it that is no username is in the
// file only, never among YARS's own words.
func TestReadFindingCoAuthors(t *testing.T) {
	f := newFx(t)
	p := filepath.Join(f.dir, "engagements", "acme", "findings", "F-001-sql-injection", "finding.md")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := finding.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := fd.SetMeta("co_authors", []string{planted, "pen2", "alice", "pen2"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, fd.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", filepath.Dir(p), "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qam", "by hand").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for name, s := range map[string]*fx{"server": f, "clone": cloneOf(t, f)} {
		if read, listed, _ := coAuthorsRead(t, s, alice); !slices.Equal(read, []string{"pen2"}) || !slices.Equal(listed, read) {
			t.Errorf("%s: read_finding %q, list_findings %q", name, read, listed)
		}
		for tool, a := range map[string]map[string]any{"read_finding": {"engagement": "acme", "finding": "F-001", "raw": true}, "list_findings": {"engagement": "acme"}} {
			sent, _ := s.wire(alice, tool, a)
			var m map[string]any
			if err := json.Unmarshal([]byte(sent), &m); err != nil {
				t.Fatal(err)
			}
			if rest, _ := json.Marshal(withoutUntrusted(m)); strings.Contains(string(rest), planted) {
				t.Errorf("%s, %s: the text is outside untrusted:\n%s", name, tool, rest)
			}
		}
	}
}

// Without a retester each copy keeps its authors; a retester is the only one.
func TestCreateRetestCoAuthors(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, pen2, bob, dora)
	f.ok(alice, "set_field", f001("field", "co_authors", "value", "pen2"))
	f.ok(alice, "set_field", f001("field", "reviewers", "value", "bob"))
	f.ok(alice, "set_field", f001("field", "severity", "value", "high"))
	f.ok(alice, "transition", f001("action", "submit"))
	f.ok(bob, "transition", f001("action", "clear"))
	f.ok(dora, "transition", f001("action", "approve"))
	for id, c := range map[string]struct {
		retester, author string
		co               []string
	}{"keeps": {"", "alice", []string{"pen2"}}, "one": {"pen2", "pen2", nil}} {
		a := map[string]any{"engagement": "acme", "id": id, "name": "Retest", "findings": "F-001"}
		if c.retester != "" {
			a["retester"] = c.retester
		}
		f.ok(dora, "create_retest", a)
		var l []struct {
			Author    string
			CoAuthors []string `json:"co_authors"`
		}
		itemsOf(t, f.ok(dora, "list_findings", map[string]any{"engagement": id}), &l)
		if len(l) != 1 || l[0].Author != c.author || !slices.Equal(l[0].CoAuthors, c.co) {
			t.Errorf("%s: %+v", id, l)
		}
	}
}

// A co-author who could review is refused as an author, and told so.
func TestAddReviewerCoAuthor(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, bob, dora)
	f.ok(alice, "set_field", f001("field", "co_authors", "value", "bob"))
	text, isErr := f.call(alice, "add_reviewer", f001("reviewer", "bob"))
	refused(t, "a co-author", text, isErr, "invalid", "bob is not a reviewer or director account on the engagement's team (or is an author of the finding)")
}

// The tools say what the field takes and who may set it, in both workflows.
func TestCoAuthorsTexts(t *testing.T) {
	for _, d := range []string{toolByName["set_field"].desc, toolByName["set_field"].simple.desc} {
		if !strings.Contains(d, "co_authors (comma-separated usernames; replaces the whole list") {
			t.Errorf("set_field: %s", d)
		}
	}
	if d := toolByName["transition"].desc; !strings.Contains(d, "an author of the finding needs one from a reviewer who is no author") {
		t.Errorf("transition: %s", d)
	}
	if d := toolByName["add_reviewer"].required[2].desc; !strings.Contains(d, "not an author of the finding") {
		t.Errorf("add_reviewer: %s", d)
	}
}
