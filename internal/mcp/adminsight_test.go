package mcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// An admin who is no director and sees their own engagements only: the tools
// list and read no other, and still make a new one.
func TestAdminSightOff(t *testing.T) {
	f := newFx(t)
	ann := config.User{Username: "ann", Role: "pentester", IsAdmin: true}
	f.accounts(alice, dora, ann)
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "secret-client", Name: "Secret"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	if text := f.ok(ann, "list_engagements", nil); !strings.Contains(text, "secret-client") {
		t.Fatalf("without the setting: %s", text)
	}
	if err := f.s.Store.SetAdminsSeeAll(false, ann); err != nil {
		t.Fatal(err)
	}
	if text := f.ok(ann, "list_engagements", nil); strings.Contains(text, "secret-client") {
		t.Errorf("listed: %s", text)
	}
	text, isErr := f.call(ann, "list_findings", map[string]any{"engagement": "secret-client"})
	refused(t, "another team's engagement", text, isErr, "not_found", "not found")
	if text := f.ok(dora, "list_engagements", nil); !strings.Contains(text, "secret-client") {
		t.Errorf("a director: %s", text)
	}

	f.ok(ann, "create_engagement", map[string]any{"id": "mine", "name": "Mine", "team": "alice"})
	on, err := f.s.Store.Members("mine")
	slices.Sort(on)
	if err != nil || !slices.Equal(on, []string{"alice", "ann"}) {
		t.Fatalf("the team: %q %v", on, err)
	}
	if text := f.ok(ann, "list_engagements", nil); !strings.Contains(text, `"mine"`) {
		t.Errorf("the new one is not listed: %s", text)
	}
}
