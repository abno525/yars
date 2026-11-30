package store

import (
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// What an account last signed off stays known when the sign-off is emptied
// (a take back, a return, a resubmit) and when the reviewer list is saved
// again with the account still on it. An account that never signed off, and
// one taken off the list, have none.
func TestSignedOffIsKept(t *testing.T) {
	s, _, fd := ready(t) // alice's, bob reviews
	signed := func(user string) string {
		t.Helper()
		h, err := s.SignedOff(eng, load(t, s, fd).F.Meta.ID, user)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	s.Transition(eng, fd, workflow.Submit, "", uAlice)
	if h := signed("bob"); h != "" {
		t.Fatalf("before any sign-off: %q", h)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	full := load(t, s, fd).Full
	if h := signed("bob"); h != full || !SameContent(h, full) {
		t.Fatalf("after the sign-off: %q, want %q", h, full)
	}
	if err := s.Transition(eng, fd, workflow.TakeBack, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if h := signed("bob"); h != full {
		t.Fatalf("after take back: %q", h)
	}
	if err := s.SetReviewers(eng, fd, []string{"bob", "carol"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if h := signed("bob"); h != full {
		t.Fatalf("after the list was saved: %q", h)
	}
	if h := signed("carol"); h != "" {
		t.Fatalf("carol never signed off: %q", h)
	}
	s.Transition(eng, fd, workflow.Submit, "", uAlice)
	if err := s.Transition(eng, fd, workflow.Return, "more proof", uCarol); err != nil {
		t.Fatal(err)
	}
	if h := signed("carol"); h != "" {
		t.Fatalf("carol only returned it: %q", h)
	}
	if h := signed("bob"); h != full {
		t.Fatalf("after a return: %q", h)
	}
	if err := s.SetReviewers(eng, fd, []string{"carol"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if h := signed("bob"); h != "" {
		t.Fatalf("off the list: %q", h)
	}
}

// A sign-off given before the digest was kept counts while it stands; one
// stored with 16 digits is for the content whose digest starts with them.
func TestSignedOffBeforeItWasKept(t *testing.T) {
	s, _, fd := ready(t)
	ref := load(t, s, fd)
	if err := s.DB().TxFor(eng, func(tx *db.Tx) error {
		return tx.PutState(eng, ref.F.Meta.ID, db.State{Status: "verification", Reviewers: []db.Reviewer{{Name: "bob", ClearedHash: ref.Full[:16]}}})
	}); err != nil {
		t.Fatal(err)
	}
	h, err := s.SignedOff(eng, ref.F.Meta.ID, "bob")
	if err != nil || h != ref.Full[:16] {
		t.Fatalf("an earlier sign-off: %q %v", h, err)
	}
	if !SameContent(h, ref.Full) || SameContent(h, "ff"+ref.Full[2:]) || SameContent("", ref.Full) {
		t.Fatal("SameContent does not read a 16-digit value as the store does")
	}
}
