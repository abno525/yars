package mcp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// setScope is the arguments of an update of a scope list, plus the given ones.
func setScope(list, rows string, kv ...string) map[string]any {
	return acme(append([]string{"list", list, "rows", rows}, kv...)...)
}

// scopeRead is the scope of read_report as it is sent.
type scopeRead struct {
	TargetsBase    string      `json:"targets_base"`
	OutOfScopeBase string      `json:"out_of_scope_base"`
	Untrusted      store.Scope `json:"untrusted"`
}

func (f *fx) scopeNow() scopeRead {
	f.t.Helper()
	text, isErr := f.wire(f.member(), "read_report", acme())
	var out struct{ Scope scopeRead }
	if err := json.Unmarshal([]byte(text), &out); isErr || err != nil {
		f.t.Fatalf("read_report: %v %s", err, text)
	}
	return out.Scope
}

// update_scope replaces one list and keeps the other, with the base that
// read_report gives for it.
func TestUpdateScope(t *testing.T) {
	f := newFx(t)
	first := f.scopeNow()
	if none := store.TargetsHash(nil); first.TargetsBase != none || first.OutOfScopeBase != none {
		t.Fatalf("the bases of empty lists: %+v", first)
	}
	m := object(t, "update", f.ok(bob, "update_scope", setScope("targets", `[{"target":" https://app.example ","note":"the shop"},{"target":"10.0.0.0/24"}]`, "base", first.TargetsBase)))
	if got := f.lastCommit(); got != "bob|report: edit targets" {
		t.Errorf("commit %q", got)
	}
	in := []store.ScopeTarget{{Target: "https://app.example", Note: "the shop"}, {Target: "10.0.0.0/24"}}
	now := f.scopeNow()
	if !slices.Equal(now.Untrusted.Targets, in) || len(now.Untrusted.OutOfScope) != 0 || m["base"] != now.TargetsBase || now.OutOfScopeBase != first.OutOfScopeBase ||
		!strings.HasPrefix(m["message"].(string), "updated targets") {
		t.Fatalf("answered %v, stored %+v", m, now)
	}

	m = object(t, "update", f.ok(alice, "update_scope", setScope("out_of_scope", `[{"target":"mail.example"}]`)))
	if got := f.lastCommit(); got != "alice|report: edit out of scope" {
		t.Errorf("commit %q", got)
	}
	now = f.scopeNow()
	if !slices.Equal(now.Untrusted.Targets, in) || !slices.Equal(now.Untrusted.OutOfScope, []store.ScopeTarget{{Target: "mail.example"}}) || m["base"] != now.OutOfScopeBase {
		t.Fatalf("answered %v, stored %+v", m, now)
	}

	f.ok(bob, "update_scope", setScope("targets", `[]`, "base", now.TargetsBase))
	if now = f.scopeNow(); len(now.Untrusted.Targets) != 0 || len(now.Untrusted.OutOfScope) != 1 {
		t.Errorf("cleared: %+v", now)
	}
}

// A refused call changes nothing.
func TestUpdateScopeRefused(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "update_scope", setScope("targets", `[{"target":"app.example"}]`))
	head := f.lastCommit()
	const row = `[{"target":"b.example"}]`
	for _, c := range []struct {
		what       string
		args       map[string]any
		code, says string
	}{
		{"a stale base", setScope("targets", row, "base", store.TargetsHash(nil)), "conflict", "the list changed since you read it; read_report again and retry"},
		{"an unknown list", setScope("in", row), "invalid", `unknown list "in"; valid lists: targets, out_of_scope`},
		{"a blank list", setScope(" ", row), "invalid", `missing argument "list"`},
		{"null", setScope("targets", `null`), "invalid", "rows must be a JSON list of {target, note}, [] to clear"},
		{"no JSON", setScope("targets", `b.example`), "invalid", "rows must be a JSON list of {target, note}: "},
		{"an unknown key", setScope("targets", `[{"target":"b.example","password":"x"}]`), "invalid", `unknown field "password"`},
		{"an empty row", setScope("targets", `[{}]`), "invalid", "row 1: a target is required"},
		{"a note alone", setScope("targets", `[{"target":"b.example"},{"note":"x"}]`), "invalid", "row 2: a target is required"},
		{"two lines", setScope("targets", `[{"target":"b\nc"}]`), "invalid", "row 1: one line, at most 500 characters"},
	} {
		text, isErr := f.call(bob, "update_scope", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	if got := f.scopeNow().Untrusted.Targets; !slices.Equal(got, []store.ScopeTarget{{Target: "app.example"}}) || f.lastCommit() != head {
		t.Errorf("after the refusals: %+v, commit %q", got, f.lastCommit())
	}

	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	text, isErr := f.call(bob, "update_scope", setScope("targets", row))
	refused(t, "archived", text, isErr, "archived", "archived")
}

func TestUpdateScopeAccess(t *testing.T) {
	f := newFx(t)
	f.outsiders("update_scope", func(eng string) map[string]any {
		return setScope("targets", `[{"target":"app.example"}]`, "engagement", eng)
	})
	tok := func(scopes ...string) db.TokenInfo { return db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: scopes} }
	args := setScope("out_of_scope", `[{"target":"mail.example"}]`)
	text, isErr := f.callTok(bob, tok("read", "comment"), "update_scope", args)
	refused(t, "a token without edit", text, isErr, "not_allowed", "this token may not edit findings")
	if text, isErr := f.callTok(bob, tok("edit"), "update_scope", args); isErr {
		t.Fatal(text)
	}
	if got := f.trailer(); got != "token #7" {
		t.Errorf("trailer %q", got)
	}
	if got := f.auditRows()[0]; got != "bob mcp.update_scope acme token #7" {
		t.Errorf("audit row %q", got)
	}
}

// update_scope works on a clone, and in the simple workflow.
func TestUpdateScopeOnCloneAndSimple(t *testing.T) {
	for name, f := range map[string]*fx{"clone": cloneOf(t, newFx(t)), "simple": newSimpleFx(t)} {
		u := f.member()
		f.ok(u, "update_scope", setScope("targets", `[{"target":"app.example"}]`))
		if got := f.lastCommit(); got != u.Username+"|report: edit targets" {
			t.Errorf("%s: commit %q", name, got)
		}
		if got := f.scopeNow().Untrusted.Targets; len(got) != 1 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
