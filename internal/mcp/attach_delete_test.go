package mcp

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// delete_attachment removes a file as the website's Delete does: a commit of
// its own, refused with the store's words while the text uses the file, and
// not found once it is gone, so a retry deletes no other one.
func TestDeleteAttachment(t *testing.T) {
	f := newFx(t)
	for _, n := range []string{"shot.png", "old.png"} {
		f.ok(alice, "add_attachment", upload(n, b64(pngBytes(t))))
	}
	f.ok(alice, "update_section", f001("section", "Impact", "body", "![s](attachments/shot.png)"))
	head := f.lastCommit()
	text, isErr := f.call(alice, "delete_attachment", f001("name", "shot.png"))
	refused(t, "in the text", text, isErr, "not_allowed", "the text uses shot.png; take it out first")
	for _, name := range []string{"none.png", "../finding.md"} {
		text, isErr := f.call(alice, "delete_attachment", f001("name", name))
		if m := object(t, name, text); !isErr || m["code"] != "not_found" {
			t.Errorf("%s: %s", name, text)
		}
	}
	if text, isErr := f.call(alice, "delete_attachment", f001()); !isErr || !strings.Contains(text, `"code":"invalid"`) {
		t.Errorf("no name: %s", text)
	}
	if f.lastCommit() != head {
		t.Fatalf("a refused delete made a commit: %s", f.lastCommit())
	}
	if got := f.ok(alice, "delete_attachment", f001("name", "old.png")); got != `{"ok":true,"message":"deleted old.png"}` {
		t.Errorf("%s", got)
	}
	if got := f.lastCommit(); got != "alice|F-001: delete old.png" {
		t.Errorf("commit %q", got)
	}
	if out := f.ok(alice, "list_attachments", f001()); strings.Contains(out, "old.png") || !strings.Contains(out, "shot.png") {
		t.Errorf("list_attachments %s", out)
	}
	if text, isErr := f.call(alice, "delete_attachment", f001("name", "old.png")); !isErr || !strings.Contains(text, `"code":"not_found"`) {
		t.Errorf("a retry: %s", text)
	}
}

// It asks what add_attachment asks: the token's edit action and engagements,
// the team, the archive, the account's right to edit the finding.
func TestDeleteAttachmentRights(t *testing.T) {
	for _, c := range []struct {
		name string
		u    config.User
		tok  *db.TokenInfo
		prep func(f *fx)
		code string
	}{
		{"read token", alice, &db.TokenInfo{Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}}, nil, "not_allowed"},
		{"another engagement's token", alice, &db.TokenInfo{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}, Engagements: []string{"beta"}}, nil, "not_allowed"},
		{"off the team", pen2, nil, func(f *fx) { f.s.Store.DB().RemoveMember("acme", "pen2") }, "not_found"},
		{"archived", alice, nil, func(f *fx) { f.s.Store.Archive("acme", dora) }, "archived"},
	} {
		f := newFx(t)
		f.ok(alice, "add_attachment", upload("shot.png", b64(pngBytes(t))))
		if c.prep != nil {
			c.prep(f)
		}
		head := f.lastCommit()
		var out string
		var isErr bool
		if c.tok != nil {
			out, isErr = f.callTok(c.u, *c.tok, "delete_attachment", f001("name", "shot.png"))
		} else {
			out, isErr = f.call(c.u, "delete_attachment", f001("name", "shot.png"))
		}
		if m := object(t, c.name, out); !isErr || m["code"] != c.code {
			t.Errorf("%s: %s", c.name, out)
		}
		if f.lastCommit() != head {
			t.Errorf("%s: a commit was made", c.name)
		}
	}
	// a complete finding: only a director edits it
	f := stateFx(t, "complete")
	f.ok(dora, "add_attachment", upload("shot.png", b64(pngBytes(t))))
	if out, isErr := f.call(alice, "delete_attachment", f001("name", "shot.png")); !isErr || !strings.Contains(out, "not_allowed") {
		t.Errorf("a pentester on a complete finding: %s", out)
	}
	if out, isErr := f.call(dora, "delete_attachment", f001("name", "shot.png")); isErr {
		t.Errorf("a director on a complete finding: %s", out)
	}
}
