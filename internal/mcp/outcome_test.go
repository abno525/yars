package mcp

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// read_finding gives how the latest finished retest of a finding ended, to
// who can open that retest with the token they use.
func TestMCPRetestOutcome(t *testing.T) {
	f := stateFx(t, "complete")
	st := f.s.Store
	const fd = "F-001-sql-injection"
	outcome := func(what, answer string) string {
		t.Helper()
		var rd struct {
			State struct {
				Outcome *struct{ Engagement, Finding, Result string } `json:"retest_outcome"`
			}
		}
		if err := json.Unmarshal([]byte(answer), &rd); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if rd.State.Outcome == nil {
			if strings.Contains(answer, "retest_outcome") || strings.Contains(answer, "rt-secret") {
				t.Errorf("%s: something of the retest is in the answer:\n%s", what, answer)
			}
			return ""
		}
		return rd.State.Outcome.Engagement + " " + rd.State.Outcome.Finding + " " + rd.State.Outcome.Result
	}
	want := func(what, answer, want string) {
		t.Helper()
		if got := outcome(what, answer); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	// the retest has acme's team, so alice is on it until she is taken off
	if err := st.CreateRetest(store.Engagement{ID: "rt-secret", Name: "RT"}, "acme", []string{fd}, "", dora); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRetestResult("rt-secret", fd, "partially_fixed", dora); err != nil {
		t.Fatal(err)
	}
	want("a draft", f.ok(dora, "read_finding", f001()), "")
	if err := st.DB().TxFor("rt-secret", func(tx *db.Tx) error {
		s, err := tx.State("rt-secret", "F-001")
		if err != nil {
			return err
		}
		s.Status = "reported"
		return tx.PutState("rt-secret", "F-001", s)
	}); err != nil {
		t.Fatal(err)
	}
	const ended = "rt-secret F-001 partially_fixed"
	want("a director", f.ok(dora, "read_finding", f001()), ended)
	want("a pentester of both teams", f.ok(alice, "read_finding", f001()), ended)
	if err := st.RemoveMember("rt-secret", "alice", dora); err != nil {
		t.Fatal(err)
	}
	want("a pentester who is not on the retest", f.ok(alice, "read_finding", f001()), "")

	tok := func(engs ...string) db.TokenInfo {
		return db.TokenInfo{Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}, Engagements: engs}
	}
	for _, c := range []struct {
		what, user string
		tk         db.TokenInfo
		want       string
	}{
		{"a token for every engagement", "dora", tok(), ended},
		{"a token for both", "dora", tok("acme", "rt-secret"), ended},
		{"a token for acme only", "dora", tok("acme"), ""},
		{"a token that names more than the account sees", "alice", tok("acme", "rt-secret"), ""},
	} {
		u := dora
		if c.user == "alice" {
			u = alice
		}
		out, isErr := f.callTok(u, c.tk, "read_finding", f001())
		if isErr {
			t.Fatalf("%s: %s", c.what, out)
		}
		want(c.what, out, c.want)
	}
	want("a clone", cloneOf(t, f).ok(dora, "read_finding", f001()), "")
	for _, d := range []string{toolByName["read_finding"].desc, toolByName["read_finding"].simple.desc} {
		if !strings.Contains(d, "retest_outcome") {
			t.Errorf("read_finding says: %s", d)
		}
	}
}

// An index that cannot be read leaves the outcome out: the finding is read all
// the same, and the error is in the log.
func TestMCPRetestOutcomeWithoutIndex(t *testing.T) {
	f := stateFx(t, "complete")
	logged := serverLog(f.s)
	if err := os.Remove(filepath.Join(f.dir, ".git", "HEAD")); err != nil {
		t.Fatal(err)
	}
	f.s.Store.Invalidate("")
	if out := f.ok(dora, "read_finding", f001()); !strings.Contains(out, `"id":"F-001"`) || strings.Contains(out, "retest_outcome") {
		t.Fatalf("the finding: %s", out)
	}
	if r, ok := failure(logged, "mcp: a finding's retest outcome is not read", "read_finding", "dora"); !ok || r.Str("err") == "" || r.Level != slog.LevelError {
		t.Fatalf("the log lacks the failure: %q", logged.Text())
	}
}

// The simple workflow gives it once the copy is complete.
func TestMCPSimpleRetestOutcome(t *testing.T) {
	f := newSimpleFx(t)
	st := f.s.Store
	const fd = "F-001-sql-injection"
	complete := func(eng string) {
		t.Helper()
		if err := st.UpdateSeverity(eng, fd, "high", "", anna); err != nil {
			t.Fatal(err)
		}
		if err := st.Transition(eng, fd, workflow.Complete, "", anna); err != nil {
			t.Fatal(err)
		}
	}
	complete("acme")
	if err := st.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{fd}, "", anna); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRetestResult("rt", fd, "fixed", anna); err != nil {
		t.Fatal(err)
	}
	if out := f.ok(anna, "read_finding", f001()); strings.Contains(out, "retest_outcome") {
		t.Fatalf("a draft copy: %s", out)
	}
	complete("rt")
	if out := f.ok(anna, "read_finding", f001()); !strings.Contains(out, `"retest_outcome":{"engagement":"rt","finding":"F-001","result":"fixed"}`) {
		t.Fatalf("a complete copy: %s", out)
	}
}
