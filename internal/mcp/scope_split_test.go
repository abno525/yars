package mcp

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// Submit, sign-off and approve are token actions of their own: a token
// with one of them takes that step only, and one with status takes the
// other steps but none of them. The scope never makes an approver.
func TestTokenStepsAreSeparate(t *testing.T) {
	tok := func(scopes ...string) db.TokenInfo { return db.TokenInfo{Kind: db.TokenMCP, Scopes: scopes} }
	f := stateFx(t, "ready")
	step := func(u config.User, tk db.TokenInfo, act string) (string, bool) {
		t.Helper()
		return f.callTok(u, tk, "transition", map[string]any{"engagement": "acme", "finding": "F-001", "action": act, "reason": "because"})
	}
	refused := func(out string, isErr bool, words string) {
		t.Helper()
		if !isErr || message(t, out) != "not allowed: this token may not "+words {
			t.Fatalf("want the token's refusal %q: %s", words, out)
		}
	}
	out, isErr := step(alice, tok("status"), "submit")
	refused(out, isErr, "submit findings")
	if out, isErr := step(alice, tok("submit"), "submit"); isErr {
		t.Fatalf("submit with submit: %s", out)
	}
	out, isErr = step(bob, tok("submit", "status"), "clear")
	refused(out, isErr, "sign off findings")
	out, isErr = step(bob, tok("approve"), "sign_off")
	refused(out, isErr, "sign off findings")
	if out, isErr := step(bob, tok("sign_off"), "sign_off"); isErr {
		t.Fatalf("sign off with sign_off: %s", out)
	}
	out, isErr = step(dora, tok("sign_off", "submit", "status"), "approve")
	refused(out, isErr, "approve findings")
	// the workflow asks the account: a reviewer's approve token approves nothing
	if out, isErr := step(bob, tok("approve"), "approve"); !isErr || strings.Contains(out, "token") || !strings.Contains(out, "not_allowed") {
		t.Fatalf("a reviewer with an approve token: %s", out)
	}
	if out, isErr := step(dora, tok("approve"), "approve"); isErr {
		t.Fatalf("a director's approve token: %s", out)
	}
	// status keeps the other steps
	if out, isErr := step(dora, tok("status"), "reopen"); isErr {
		t.Fatalf("reopen with status: %s", out)
	}
	if out, isErr := step(alice, tok("status"), "take_back"); isErr {
		t.Fatalf("take back with status: %s", out)
	}
	out, isErr = step(alice, tok("approve", "status"), "submit")
	refused(out, isErr, "submit findings")
}

// In the simple workflow complete is the approve action, and its refusal
// says complete.
func TestSimpleCompleteNeedsApprove(t *testing.T) {
	f := simpleStateFx(t, "ready")
	complete := f001("action", "complete")
	out, isErr := f.callTok(anna, db.TokenInfo{Kind: db.TokenMCP, Scopes: []string{"status", "edit"}}, "transition", complete)
	if !isErr || message(t, out) != "not allowed: this token may not complete findings" {
		t.Fatalf("complete with status: %s", out)
	}
	if out, isErr := f.callTok(anna, db.TokenInfo{Kind: db.TokenMCP, Scopes: []string{"approve"}}, "transition", complete); isErr {
		t.Fatalf("complete with approve: %s", out)
	}
}
