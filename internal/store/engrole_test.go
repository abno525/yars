package store

import (
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// uLena has the account's role pentester; the tests make her a lead.
var uLena = config.User{Username: "lena", Role: "pentester"}

// roleOn gives user role on e's team, in the database's words.
func roleOn(t *testing.T, s *Store, e, user, role string) {
	t.Helper()
	if err := s.db.TxFor(e, func(tx *db.Tx) error {
		if err := tx.AddMembers(e, user); err != nil {
			return err
		}
		_, err := tx.SetMemberRole(e, user, role)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// secondEng makes the engagement beta.
func secondEng(t *testing.T, s *Store) {
	t.Helper()
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, alice); err != nil {
		t.Fatal(err)
	}
}

// A lead opens no engagement by leading one, and no notice of another.
func TestLeadSeesOnlyTheirs(t *testing.T) {
	s, _ := withEngagement(t)
	secondEng(t, s)
	accounts(t, s, []config.User{uLena})
	roleOn(t, s, eng, "lena", "lead")
	u := s.In(uLena, eng)
	if u.EngRole != "director" || !workflow.AtLeast(u, "director") {
		t.Fatalf("a lead's role there: %q", u.EngRole)
	}
	if s.SeesAll(u) || s.CanSee(u, "beta") || !s.CanSee(u, eng) {
		t.Error("a lead sees every engagement")
	}
	if v, err := s.Visible(u); err != nil || v.All() || len(v.engs) != 1 || !v.Has(eng) {
		t.Errorf("visible %v %v", v, err)
	}
	for _, e := range []string{eng, "beta"} {
		if _, err := s.db.AddNotification(db.Notification{User: "lena", Eng: e, Event: "mentioned", Text: e}); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := s.Notifications(u, false, 10); err != nil || len(l) != 1 || l[0].Eng != eng {
		t.Errorf("notifications %+v %v", l, err)
	}
	if n, err := s.UnreadCount(u); err != nil || n != 1 {
		t.Errorf("unread %d %v", n, err)
	}
}

// In reads the role of one engagement anew: one carried in from another does
// not count.
func TestInForgetsOtherEngagement(t *testing.T) {
	s, _ := withEngagement(t)
	secondEng(t, s)
	roleOn(t, s, eng, "lena", "lead")
	roleOn(t, s, "beta", "lena", "")
	if u := s.In(s.In(uLena, eng), "beta"); u.EngRole != "" || workflow.AtLeast(u, "reviewer") {
		t.Errorf("the role of %s counts in beta: %+v", eng, u)
	}
	if u := s.In(s.In(uLena, eng), "none"); u.EngRole != "" {
		t.Errorf("in no engagement: %+v", u)
	}
	roleOn(t, s, "beta", "lena", "reviewer")
	if u := s.In(uLena, "beta"); u.EngRole != "reviewer" {
		t.Errorf("a reviewer there: %+v", u)
	}
	// a word this version does not know gives nothing
	roleOn(t, s, "beta", "lena", "owner")
	if u := s.In(uLena, "beta"); u.EngRole != "" {
		t.Errorf("an unknown role: %+v", u)
	}
	lead := s.In(uLena, eng)
	if u := New(s.repo, config.Default(), nil).In(lead, eng); u.EngRole != "" {
		t.Errorf("without a database: %+v", u)
	}
	// a read that fails gives none
	s.db.Close()
	if u := s.In(lead, eng); u.EngRole != "" {
		t.Errorf("a failed read keeps %+v", u)
	}
}

// The simple workflow has no roles: a row left there gives none.
func TestInSimple(t *testing.T) {
	s, _ := newSimpleStore(t)
	accounts(t, s, []config.User{uLena})
	roleOn(t, s, eng, "lena", "lead")
	if u := s.In(uLena, eng); u.EngRole != "" {
		t.Errorf("%+v", u)
	}
	if led, err := s.Led(); err != nil || len(led) != 0 {
		t.Errorf("led: %v %v", led, err)
	}
}

// Led has each engagement's enabled leads, with a director's role there. A
// Reviewer leads nothing.
func TestLed(t *testing.T) {
	s, _ := withEngagement(t)
	secondEng(t, s)
	accounts(t, s, []config.User{uLena})
	roleOn(t, s, eng, "lena", "lead")
	roleOn(t, s, "beta", "lena", "reviewer")
	led, err := s.Led()
	if err != nil || len(led) != 1 || len(led[eng]) != 1 || led[eng][0].Username != "lena" || !workflow.AtLeast(led[eng][0], "director") {
		t.Fatalf("led: %+v %v", led, err)
	}
	// an MCP account that leads has no Inbox: what it can approve waits for the
	// directors too
	accounts(t, s, []config.User{{Username: "bot", Role: "pentester", MCP: true}})
	roleOn(t, s, eng, "bot", "lead")
	roleOn(t, s, "beta", "bot", "lead")
	if led, err := s.Led(); err != nil || len(led) != 1 || len(led[eng]) != 1 || led[eng][0].Username != "lena" {
		t.Errorf("an MCP account leads: %+v %v", led, err)
	}
	if err := s.db.SetDisabled("lena", true); err != nil {
		t.Fatal(err)
	}
	if led, err := s.Led(); err != nil || len(led) != 0 {
		t.Errorf("the lead is disabled: %+v %v", led, err)
	}
	if led, err := New(s.repo, config.Default(), nil).Led(); err != nil || len(led) != 0 {
		t.Errorf("without a database: %+v %v", led, err)
	}
}
