package mcp

import (
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// A tool that writes into a finding says when the finding is closed: an
// assistant that read it before does not know. Nothing is refused for it.
func TestAnswersNameAClosedFinding(t *testing.T) {
	const text = "typed text"
	writes := func(what string, f *fx, u config.User, note any) {
		t.Helper()
		thread, _ := object(t, "add_chat_message", f.ok(u, "add_chat_message", f001("text", "a thread")))["id"].(string)
		for _, c := range []struct {
			tool string
			a    map[string]any
		}{
			{"update_section", f001("section", "Impact", "body", text+what)},
			{"set_field", f001("field", "title", "value", "Typed title "+what)},
			{"set_field", f001("field", "assets", "value", `[{"host":"typed.example"}]`)},
			{"add_attachment", f001("name", "typed.txt", "content", "YSBmaWxl")},
			{"delete_attachment", f001("name", "typed.txt")},
			{"add_chat_message", f001("text", "typed message")},
			{"resolve_thread", f001("thread", thread)},
			{"reopen_thread", f001("thread", thread)},
		} {
			if m := object(t, c.tool, f.ok(u, c.tool, c.a)); m["ok"] != true || m["note"] != note {
				t.Errorf("%s, %s: note %v, want %v in %v", what, c.tool, m["note"], note, m)
			}
		}
		// what only reads has the state in its own words
		if m := object(t, "read_finding", f.ok(u, "read_finding", f001())); m["note"] != nil {
			t.Errorf("%s: read_finding has the note %v", what, m["note"])
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	other := func(f *fx, by config.User) string {
		t.Helper()
		ref, err := f.s.Store.CreateFinding("acme", "XSS", by.GitAuthor())
		must(err)
		return ref.Dir
	}

	f := newFx(t)
	writes("open", f, dora, nil)
	must(f.s.Store.Merge("acme", "F-001", other(f, alice), dora))
	writes("merged", f, dora, "F-001 is withdrawn: merged into F-002")

	// only a reason, and one that says a merge there was none of: a person's words
	f = newFx(t)
	must(f.s.Store.Withdraw("acme", "F-001", store.WithdrawAs{Type: "other"}, "merged into F-009", alice, nil))
	writes("withdrawn", f, dora, "F-001 is withdrawn")

	f = newSimpleFx(t)
	f.ok(anna, "set_field", f001("field", "severity", "value", "high"))
	must(f.s.Store.Transition("acme", "F-001", workflow.Complete, "", anna))
	writes("completed", f, ben, "F-001 is complete")
	must(f.s.Store.Transition("acme", "F-001", workflow.Report, "", anna))
	writes("reported", f, ben, "F-001 is reported")
}
