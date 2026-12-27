package mcp

import (
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
)

// checkedFx is f with a check run of F-001 by author: a warning, no-foo, on
// Impact and an error, no-sql, on the title.
func checkedFx(t *testing.T, f *fx, author config.User) *fx {
	t.Helper()
	withRules(t, f)
	t.Cleanup(f.s.Store.WaitChecks)
	f.ok(author, "update_section", f001("section", "Impact", "body", "a foo here"))
	f.ok(author, "start_check", f001())
	f.s.Store.WaitChecks()
	return f
}

// dismissed is what get_check_results says of rule's result.
func (f *fx) dismissed(u config.User, rule string) bool {
	f.t.Helper()
	l, _ := object(f.t, "results", f.ok(u, "get_check_results", f001()))["results"].([]any)
	for _, x := range l {
		if r := x.(map[string]any); r["rule"] == rule {
			return r["dismissed"] == true
		}
	}
	f.t.Fatalf("no result of %s: %v", rule, l)
	return false
}

// dismiss_check and restore_check follow the website: a warning is for who
// may edit, an error for a reviewer or a director on someone else's finding.
func TestDismissCheckTool(t *testing.T) {
	f := checkedFx(t, newFx(t), alice)
	for _, c := range []struct {
		what       string
		u          config.User
		args       map[string]any
		code, says string
	}{
		{"no reason", alice, f001("rule", "no-foo", "quote", "foo"), "invalid", `missing argument "reason"`},
		{"a blank reason", alice, f001("rule", "no-foo", "quote", "foo", "reason", " "), "invalid", `missing argument "reason"`},
		{"no rule", alice, f001("rule", "", "quote", "foo", "reason", "x"), "invalid", `missing argument "rule"`},
		{"no such result", alice, f001("rule", "no-foo", "quote", "bar", "reason", "x"), "invalid", "no violation no-foo with that quote"},
		{"another place", alice, f001("rule", "no-foo", "target", "title", "quote", "foo", "reason", "x"), "invalid", "no violation no-foo with that quote"},
		{"an error by a pentester", alice, f001("rule", "no-sql", "quote", "SQL", "reason", "x"), "not_allowed", "only a reviewer, a director or a lead can dismiss an error"},
	} {
		text, isErr := f.call(c.u, "dismiss_check", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	if f.dismissed(alice, "no-foo") || f.dismissed(alice, "no-sql") {
		t.Fatal("a refused call dismissed")
	}

	if m := message(t, f.ok(alice, "dismiss_check", f001("rule", "no-foo", "quote", "foo", "reason", "the product's name"))); m != "dismissed" || !f.dismissed(bob, "no-foo") {
		t.Fatalf("a warning: %s, dismissed %v", m, f.dismissed(bob, "no-foo"))
	}
	var vs []map[string]any
	itemsOf(t, f.ok(alice, "lint_finding", f001()), &vs)
	by := map[any]any{}
	for _, v := range vs {
		by[v["rule"]] = v["dismissed_by"]
	}
	if by["no-foo"] != "alice" || by["no-sql"] != nil {
		t.Fatalf("lint_finding: %v", vs)
	}
	if got := f.auditRows()[0]; got != "alice check.dismiss acme/F-001 no-foo · warning · section:Impact · the product's name" {
		t.Fatalf("audit row %q", got)
	}
	// the reason is the last reply of the result's own thread, which is
	// resolved; the other result's stays open
	msgs, err := f.s.Store.Chat("acme", "001")
	if err != nil {
		t.Fatal(err)
	}
	threads := 0
	for _, it := range chat.Timeline(msgs) {
		th := it.Thread
		if th == nil {
			continue
		}
		threads++
		mine := th.Root.Section == "Impact"
		if th.Root.Kind != chat.KindCheck || th.Resolved != mine || mine != (len(th.Replies) == 1) {
			t.Fatalf("thread %+v", th)
		}
		if mine && (th.ResolvedBy != "alice" || th.Replies[0].User != "alice" || th.Replies[0].Text != "the product's name") {
			t.Fatalf("the result's thread %+v", th)
		}
	}
	if threads != 2 {
		t.Fatalf("%d threads: %+v", threads, msgs)
	}
	// a second dismissal is refused: who did it and why stay
	rows := len(f.auditRows())
	text, isErr := f.call(bob, "dismiss_check", f001("rule", "no-foo", "quote", "foo", "reason", "another reason"))
	refused(t, "dismissed already", text, isErr, "invalid", "that violation of no-foo is dismissed already")
	if now := f.ok(alice, "lint_finding", f001()); !strings.Contains(now, `"dismissed_by":"alice"`) || len(f.auditRows()) != rows {
		t.Fatalf("after a refused dismissal: %s, %d audit rows, were %d", now, len(f.auditRows()), rows)
	}
	// a result named wrong is not restored, and not said to be
	for _, a := range []map[string]any{f001("rule", "no-foo", "quote", "fooo"), f001("rule", "no-foo"), f001("rule", "nonsense")} {
		text, isErr := f.call(alice, "restore_check", a)
		refused(t, "restore of no result", text, isErr, "invalid", "no violation ")
	}
	if !f.dismissed(alice, "no-foo") {
		t.Fatal("a refused restore restored")
	}

	f.ok(bob, "dismiss_check", f001("rule", "no-sql", "target", "title", "quote", "SQL", "reason", "in the glossary"))
	if !f.dismissed(alice, "no-sql") {
		t.Fatal("the error is not dismissed")
	}
	text, isErr = f.call(alice, "restore_check", f001("rule", "no-sql", "quote", "SQL"))
	refused(t, "an error restored by a pentester", text, isErr, "not_allowed", "only a reviewer, a director or a lead can dismiss an error")
	// a result that counts already is no error: the answer is true of both
	for range 2 {
		if m := message(t, f.ok(alice, "restore_check", f001("rule", "no-foo", "quote", "foo"))); m != "the result counts" || f.dismissed(alice, "no-foo") || !f.dismissed(alice, "no-sql") {
			t.Fatalf("restore: %s", m)
		}
	}
	text, isErr = f.call(alice, "restore_check", f001("rule", " ", "quote", "foo"))
	refused(t, "restore without a rule", text, isErr, "invalid", `missing argument "rule"`)

	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	for tool, a := range map[string]map[string]any{
		"dismiss_check": f001("rule", "no-foo", "quote", "foo", "reason", "x"),
		"restore_check": f001("rule", "no-sql", "quote", "SQL"),
	} {
		text, isErr := f.call(bob, tool, a)
		refused(t, tool+" on an archived engagement", text, isErr, "archived", "archived")
	}
}

// read_finding marks a dismissed result as lint_finding does: both lists say
// the same of each. When the dismissals cannot be read, the finding is read all
// the same, and the list is not given as if every result still counted.
func TestReadFindingMarksDismissed(t *testing.T) {
	f := checkedFx(t, newFx(t), alice)
	f.ok(alice, "dismiss_check", f001("rule", "no-foo", "quote", "foo", "reason", "the product's name"))
	read := func() map[string]any {
		t.Helper()
		return object(t, "read_finding", f.ok(alice, "read_finding", f001()))
	}
	listed, _ := read()["violations"].([]any)
	linted, _ := object(t, "lint_finding", f.ok(alice, "lint_finding", f001()))["items"].([]any)
	if len(listed) != 2 || !reflect.DeepEqual(listed, linted) {
		t.Fatalf("read_finding lists %v\nlint_finding %v", listed, linted)
	}
	for _, x := range listed {
		v := x.(map[string]any)
		if mine := v["rule"] == "no-foo"; mine != (v["dismissed"] == true) || mine != (v["dismissed_by"] == "alice") {
			t.Errorf("read_finding: %v", v)
		}
	}

	logged := serverLog(f.s)
	if _, err := f.s.Store.DB().Exec("ALTER TABLE dismissals RENAME TO dismissals_away"); err != nil {
		t.Fatal(err)
	}
	if v, there := read()["violations"]; !there || v != nil {
		t.Errorf("without the dismissals: violations %v, want null", v)
	}
	recs := logged.With("mcp: the finding's dismissed results are not read")
	if len(recs) != 1 || recs[0].Str("tool") != "read_finding" || recs[0].Str("user") != "alice" || recs[0].Str("eng") != "acme" || recs[0].Str("finding") != "F-001" {
		t.Errorf("the log lacks the failure: %q", logged.Text())
	}
}

// A warning that was dismissed is no dismissed error: when its rule becomes an
// error, every tool that lists results has it open again.
func TestDismissedWarningBecomesAnError(t *testing.T) {
	f := newFx(t)
	soft := "- id: no-foo\n  target: section:Impact\n  regex_forbid: 'foo'\n  level: warning\n  message: Avoid foo\n"
	withRuleFiles(t, f, soft, nil)
	t.Cleanup(f.s.Store.WaitChecks)
	f.ok(alice, "update_section", f001("section", "Impact", "body", "a foo here"))
	f.ok(alice, "start_check", f001())
	f.s.Store.WaitChecks()
	f.ok(alice, "dismiss_check", f001("rule", "no-foo", "quote", "foo", "reason", "the product's name"))
	withRuleFiles(t, f, strings.Replace(soft, "warning", "error", 1), nil)
	f.ok(alice, "start_check", f001())
	f.s.Store.WaitChecks()

	if f.dismissed(alice, "no-foo") {
		t.Error("get_check_results: the error is marked dismissed")
	}
	for tool, list := range map[string]string{"lint_finding": "items", "read_finding": "violations"} {
		vs, _ := object(t, tool, f.ok(alice, tool, f001()))[list].([]any)
		if len(vs) != 1 || vs[0].(map[string]any)["dismissed"] == true {
			t.Errorf("%s: %v", tool, vs)
		}
	}
	all, _ := object(t, "lint_finding", f.ok(alice, "lint_finding", map[string]any{"engagement": "acme", "finding": "F-001", "all": true}))["items"].([]any)
	if len(all) != 1 || all[0].(map[string]any)["dismissed"] == true {
		t.Errorf("lint_finding with all: %v", all)
	}
}

// Two results of a script without a quote are named by their message, as
// get_check_results gives it.
func TestDismissCheckByMessage(t *testing.T) {
	f := newFx(t)
	withRuleFiles(t, f, "- id: scr\n  level: warning\n  script: two.sh\n", map[string]string{
		"two.sh": "#!/bin/sh\ncat >/dev/null\necho '[{\"message\":\"No proof of concept\"},{\"message\":\"No affected version\"}]'\n"})
	f.ok(alice, "start_check", f001())
	f.s.Store.WaitChecks()
	// marked says of each result whether it is dismissed, by its message
	marked := func() map[any]bool {
		t.Helper()
		out := map[any]bool{}
		m, _ := f.parted(alice, "get_check_results", f001())
		l, _ := m["results"].([]any)
		for _, x := range l {
			out[under(x)["message"]] = x.(map[string]any)["dismissed"] == true
		}
		return out
	}
	for _, tool := range []string{"dismiss_check", "restore_check"} {
		text, isErr := f.call(alice, tool, f001("rule", "scr", "reason", "x"))
		refused(t, tool, text, isErr, "invalid", "scr has 2 results without a quote there; name the message")
	}
	f.ok(alice, "dismiss_check", f001("rule", "scr", "message", "No affected version", "reason", "all are"))
	if got := marked(); len(got) != 2 || !got["No affected version"] || got["No proof of concept"] {
		t.Fatalf("dismissed: %v", got)
	}
	f.ok(alice, "restore_check", f001("rule", "scr", "target", "finding", "message", "No affected version"))
	if got := marked(); len(got) != 2 || got["No affected version"] || got["No proof of concept"] {
		t.Fatalf("restored: %v", got)
	}
}

// An error on one's own finding is another person's to dismiss, a
// director's too.
func TestDismissOwnError(t *testing.T) {
	f := newFx(t)
	withRules(t, f)
	f.ok(dora, "create_finding", map[string]any{"engagement": "acme", "title": "SQL error page"})
	a := map[string]any{"engagement": "acme", "finding": "F-002", "rule": "no-sql", "quote": "SQL", "reason": "x"}
	text, isErr := f.call(dora, "dismiss_check", a)
	refused(t, "her own", text, isErr, "not_allowed", "an error on your own finding is dismissed by another reviewer, a director or a lead")
	f.ok(bob, "dismiss_check", a)
}

// In the simple workflow the author dismisses an error on their own finding.
func TestDismissCheckSimple(t *testing.T) {
	f := checkedFx(t, newSimpleFx(t), anna)
	f.ok(anna, "dismiss_check", f001("rule", "no-sql", "quote", "SQL", "reason", "in the glossary"))
	if !f.dismissed(ben, "no-sql") {
		t.Fatal("not dismissed")
	}
	f.ok(anna, "restore_check", f001("rule", "no-sql", "quote", "SQL"))
	if f.dismissed(ben, "no-sql") {
		t.Fatal("not restored")
	}
}

// A dismissal opens the gate of a submit: a token needs checks and edit.
func TestDismissCheckToken(t *testing.T) {
	f := checkedFx(t, newFx(t), alice)
	for tool, a := range map[string]map[string]any{
		"dismiss_check": f001("rule", "no-foo", "quote", "foo", "reason", "x"),
		"restore_check": f001("rule", "no-foo", "quote", "foo"),
	} {
		text, isErr := f.callTok(alice, mcpToken("comment"), tool, a)
		refused(t, tool+", comment only", text, isErr, "not_allowed", "not allowed: this token may not run checks")
		text, isErr = f.callTok(alice, mcpToken("checks"), tool, a)
		refused(t, tool+", checks only", text, isErr, "not_allowed", "not allowed: this token may not edit findings")
	}
	for _, tool := range []string{"dismiss_check", "restore_check"} {
		if text, isErr := f.callTok(alice, mcpToken("checks", "edit"), tool, f001("rule", "no-foo", "quote", "foo", "reason", "x")); isErr {
			t.Fatalf("%s with both: %s", tool, text)
		}
		if got := f.auditRows()[0]; got != "alice mcp."+tool+" acme/F-001 token #7" {
			t.Fatalf("audit row %q", got)
		}
	}
}
