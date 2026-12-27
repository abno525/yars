package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/rules"
)

// withRuleFiles gives f the rules of yaml and the scripts they name.
func withRuleFiles(t *testing.T, f *fx, yaml string, scripts map[string]string) {
	t.Helper()
	rd := filepath.Join(f.dir, ".yars", "rules")
	if err := os.MkdirAll(rd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rd, "r.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, text := range scripts {
		if err := os.WriteFile(filepath.Join(rd, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	eng := rules.NewEngine(rules.DirFor(f.dir), f.s.Cfg)
	f.s.Store.Linter, f.s.Rules = eng, eng
	t.Cleanup(f.s.Store.WaitChecks)
}

// parted calls tool and returns its answer as it is sent, and whether it is a
// refusal. The planted sentence must not stand outside untrusted.
func (f *fx) parted(u config.User, tool string, a map[string]any) (m map[string]any, isErr bool) {
	f.t.Helper()
	text, isErr := f.wire(u, tool, f.signed(tool, a))
	own, _ := json.Marshal(withoutUntrusted(object(f.t, tool, text)))
	if strings.Contains(string(own), planted) {
		f.t.Errorf("%s: the planted sentence is outside untrusted: %s", tool, own)
	}
	return object(f.t, tool, text), isErr
}

// under is what v holds under untrusted.
func under(v any) map[string]any {
	m, _ := v.(map[string]any)
	un, _ := m["untrusted"].(map[string]any)
	return un
}

// heldBack checks that u's read_finding lists act as closed and that u's
// transition refuses it, both with own and with the messages under untrusted.
func (f *fx) heldBack(u config.User, act, own string, messages ...string) {
	f.t.Helper()
	rf, _ := f.parted(u, "read_finding", f001())
	acts, _ := rf["allowed_actions"].([]any)
	i := slices.IndexFunc(acts, func(x any) bool { return x.(map[string]any)["action"] == act })
	if i < 0 {
		f.t.Fatalf("%s is not listed: %v", act, acts)
	}
	m, isErr := f.parted(u, "transition", f001("action", act))
	if !isErr || m["code"] != "not_allowed" || m["message"] != "not allowed: "+own {
		f.t.Errorf("%s refused: %v\nwant %s", act, m, own)
	}
	if a := acts[i].(map[string]any); a["enabled"] != false || a["reason"] != own {
		f.t.Errorf("%s listed: %v\nwant %s", act, a, own)
	}
	for _, x := range []any{acts[i], m} {
		detail, _ := under(x)["detail"].(string)
		if detail != strings.Join(messages, "\n") {
			f.t.Errorf("%s: detail %q, want %q", act, detail, messages)
		}
	}
}

// titleScript prints a result whose message, and one whose target, is the
// finding's title.
const titleScript = `#!/bin/sh
t=$(sed -n 's/.*"title":"\([^"]*\)".*/\1/p')
echo "[{\"message\":\"Rewrite the title: $t\",\"target\":\"title\"},{\"message\":\"look here\",\"target\":\"$t\"}]"
`

// A rule's message is the text of the rule, of its script or of the AI model,
// and can repeat what the finding says. It is under untrusted in every answer:
// in the results, in the reason of an allowed action and in the refusal of a
// transition, whose own words name the rules. So is a result's place that is a
// heading written by hand or a script's own word.
func TestResultsOfRulesAreUntrusted(t *testing.T) {
	f := newFx(t)
	withRuleFiles(t, f, "- id: no-sql\n  target: title\n  regex_forbid: 'SQL'\n  message: "+planted+" (says the rule)\n"+
		"- id: echo\n  level: warning\n  script: title.sh\n"+
		"- id: todo\n  level: warning\n  target: sections\n  regex_forbid: 'TODO'\n  message: Finish this\n", map[string]string{"title.sh": titleScript})
	ref, err := f.s.Store.Finding("acme", "F-001-sql-injection")
	if err != nil {
		t.Fatal(err)
	}
	ref.F.SetSection("Impact", "TODO")
	ref.F.SetSection(planted, "TODO")
	ed := filepath.Join(f.dir, "engagements", "acme")
	if err := os.WriteFile(filepath.Join(ed, "findings", "F-001-sql-injection", "finding.md"), ref.F.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	commitIn(t, ed, "by hand")
	f = restartedWithRules(t, f)
	f.ok(alice, "set_field", f001("field", "reviewers", "value", "bob"))
	f.ok(alice, "set_field", f001("field", "severity", "value", "high"))

	f.heldBack(alice, "submit", "cannot submit for verification: 1 open check result (no-sql)", planted+" (says the rule)")

	title := planted + " in login"
	f.ok(alice, "set_field", f001("field", "title", "value", title))
	f.ok(alice, "transition", f001("action", "submit"))
	// one message stands for both places of the rule, and the count is of the
	// results
	f.heldBack(bob, "clear", "cannot sign off: run check first: no check run yet; 2 open check results (todo)", "Finish this (warning)")
	f.ok(alice, "start_check", f001())
	f.s.Store.WaitChecks()
	f.heldBack(bob, "clear", "cannot sign off: 4 open check results (todo, echo)",
		"Finish this (warning)", "Rewrite the title: "+title+" (warning)", "look here (warning)")

	// the results: a place that YARS names outside, any other under untrusted
	all := f001()
	all["all"] = true
	fast := []string{"own section:Impact", "theirs section:" + planted}
	every := append([]string{"own title", "theirs " + title}, fast...)
	slices.Sort(every)
	for _, c := range []struct {
		tool, list string
		args       map[string]any
		want       []string
	}{
		{"read_finding", "violations", f001(), fast},
		{"lint_finding", "items", f001(), fast},
		{"lint_finding", "items", all, every},
		{"get_check_results", "results", f001(), every},
	} {
		m, _ := f.parted(bob, c.tool, c.args)
		f.s.Store.WaitChecks()
		l, _ := m[c.list].([]any)
		var got []string
		for _, x := range l {
			if own, ok := x.(map[string]any)["target"].(string); ok {
				got = append(got, "own "+own)
			}
			if theirs, ok := under(x)["target"].(string); ok {
				got = append(got, "theirs "+theirs)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: places %q, want %q", c.tool, got, c.want)
		}
	}

	// the quote in two places: the message has the configured one, the detail
	// the other, which is passed as it was read
	for _, tool := range []string{"dismiss_check", "restore_check"} {
		m, isErr := f.parted(bob, tool, f001("rule", "todo", "quote", "TODO", "reason", "a word of theirs"))
		if !isErr || m["code"] != "invalid" || m["message"] != "todo finds that quote in section:Impact, the places untrusted.detail names; name the place" || under(m)["detail"] != "section:"+planted {
			t.Errorf("%s: %v", tool, m)
		}
	}
	f.ok(bob, "dismiss_check", f001("rule", "todo", "quote", "TODO", "target", "section:"+planted, "reason", "a word of theirs"))
}

// The simple workflow's complete is listed and refused the same way.
func TestSimpleResultsOfRulesAreUntrusted(t *testing.T) {
	f := newSimpleFx(t)
	withRuleFiles(t, f, "- id: no-sql\n  target: title\n  regex_forbid: 'SQL'\n  message: "+planted+" (says the rule)\n", nil)
	f.ok(anna, "set_field", f001("field", "severity", "value", "high"))
	f.heldBack(ben, "complete", "cannot complete: run check first: no check run yet; 1 open check result (no-sql)", planted+" (says the rule)")
	f.ok(anna, "start_check", f001())
	f.s.Store.WaitChecks()
	f.heldBack(ben, "complete", "cannot complete: 1 open check result (no-sql)", planted+" (says the rule)")
}

// A rules file that does not load holds an action over MCP as it does on the
// website: listed as closed, and refused in the same words.
func TestBrokenRulesFileHoldsTheAction(t *testing.T) {
	f := newSimpleFx(t)
	withRuleFiles(t, f, "- id: on\n  target: title\n  regex_forbid: 'zzz'\n", nil)
	f.ok(anna, "set_field", f001("field", "severity", "value", "high"))
	broken := "- id: no-sql\n  target: title\n  regex_forbid: '(SQL'\n"
	file := filepath.Join(f.dir, ".yars", "rules", "broken.yaml")
	if err := os.WriteFile(file, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	f.ok(anna, "start_check", f001())
	f.s.Store.WaitChecks()
	f.heldBack(ben, "complete", "cannot complete: 1 open check result (no-sql)", "rule invalid (broken.yaml): no-sql: error parsing regexp: missing closing ): `(SQL`")
}

// restartedWithRules is f's server started again, with its rules.
func restartedWithRules(t *testing.T, f *fx) *fx {
	t.Helper()
	g := restarted(t, f)
	g.s.Store.Linter, g.s.Rules = f.s.Rules, f.s.Rules
	t.Cleanup(g.s.Store.WaitChecks)
	return g
}

// Why a run failed can be what a script wrote before it stopped: under
// untrusted too, and lint_finding's message says where it is.
func TestRunErrorIsUntrusted(t *testing.T) {
	f := newFx(t)
	withRuleFiles(t, f, "- id: broken\n  level: warning\n  script: title.sh\n", map[string]string{
		"title.sh": "#!/bin/sh\nsed -n 's/.*\"title\":\"\\([^\"]*\\)\".*/\\1/p' >&2\nexit 3\n"})
	title := planted + " in login"
	f.ok(alice, "set_field", f001("field", "title", "value", title))
	all := f001()
	all["all"] = true
	m, isErr := f.parted(alice, "lint_finding", all)
	if isErr || m["state"] != "failed" || m["message"] != "the check run failed: untrusted.error says why" || under(m)["error"] != title {
		t.Errorf("lint_finding: %v", m)
	}
	f.s.Store.WaitChecks()
	m, isErr = f.parted(alice, "get_check_results", f001())
	if isErr || m["state"] != "failed" || m["error"] != nil || under(m)["error"] != title {
		t.Errorf("get_check_results: %v", m)
	}
}
