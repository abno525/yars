package mcp

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
)

// A message its writer deleted reaches an agent without its text: read_chat
// and read_finding give the line in its place, marked deleted; an edited one
// carries the time of the edit and the new text only.
func TestDeletedChatMessageOverMCP(t *testing.T) {
	f := newFx(t)
	st := f.s.Store
	root, err := st.PostChat("acme", "F-001", chat.Message{Text: "the key is MARKER-KEY"}, bob)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := st.PostChat("acme", "F-001", chat.Message{Text: "first MARKER-OLD", Reply: root.ID}, alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EditChat("acme", "F-001", r1.ID, "second wording", alice); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteChat("acme", "F-001", root.ID, bob); err != nil {
		t.Fatal(err)
	}
	a := map[string]any{"engagement": "acme", "finding": "F-001"}
	for _, tool := range []string{"read_chat", "read_finding"} {
		out := f.ok(alice, tool, a)
		if strings.Contains(out, "MARKER") {
			t.Errorf("%s holds a deleted or replaced text:\n%s", tool, out)
		}
		if !strings.Contains(out, `"deleted":true`) || !strings.Contains(out, "second wording") || !strings.Contains(out, root.ID) {
			t.Errorf("%s lacks the tombstone, the thread or the reply:\n%s", tool, out)
		}
	}
	if out := f.ok(alice, "read_chat", a); !strings.Contains(out, `"edited":"20`) {
		t.Errorf("read_chat does not say the reply was edited:\n%s", out)
	}
}
