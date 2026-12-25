package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// sightFx is a store with the engagements acme, beta and theirs, an admin who
// is no director on the team of acme, and the switch off.
func sightFx(t *testing.T) *Store {
	t.Helper()
	s, _ := withEngagement(t)
	secondEng(t, s)
	if err := s.CreateEngagement(Engagement{ID: theirs, Name: theirs}, System); err != nil {
		t.Fatal(err)
	}
	accounts(t, s, []config.User{uAlice, uBob, uDora, uAdmin})
	member(t, s, eng, "ann")
	if err := s.SetAdminsSeeAll(false, uAdmin); err != nil {
		t.Fatal(err)
	}
	return s
}

// Without the setting, and so after an upgrade, admins see every engagement.
func TestAdminSightDefault(t *testing.T) {
	s, _ := withEngagement(t)
	if on, err := s.AdminsSeeAll(); !on || err != nil {
		t.Errorf("unset: %v %v", on, err)
	}
	if !s.SeesAll(uAdmin) || !s.CanSee(uAdmin, eng) {
		t.Error("an admin does not see every engagement after an upgrade")
	}
	if v, err := s.Visible(uAdmin); !v.All() || err != nil {
		t.Errorf("visible %v %v", v, err)
	}
	// a clone has no setting
	if !New(s.repo, config.Default(), nil).SeesAll(uAdmin) {
		t.Error("without a database an admin does not see all")
	}
	// a word this version does not know shows less, not more
	for v, want := range map[string]bool{"on": true, "off": false, "some": false, "": true} {
		if err := s.db.SetSetting(db.AdminsSeeAllKey, v); err != nil {
			t.Fatal(err)
		}
		if s.SeesAll(uAdmin) != want {
			t.Errorf("%q: sees all %v", v, !want)
		}
	}
	s.db.Close()
	if s.SeesAll(uAdmin) || s.CanSee(uAdmin, eng) {
		t.Error("a setting that is not read shows every engagement")
	}
	if !s.SeesAll(uDora) {
		t.Error("a director asks the setting")
	}
}

// Off: an admin who is no director sees what is theirs. Directors see all.
func TestAdminSightOff(t *testing.T) {
	s := sightFx(t)
	if s.SeesAll(uAdmin) || !s.CanSee(uAdmin, eng) || s.CanSee(uAdmin, "beta") || s.CanSee(uAdmin, theirs) {
		t.Error("the admin's engagements are not those of their teams")
	}
	if v, err := s.Visible(uAdmin); err != nil || v.All() || len(v.engs) != 1 || !v.Has(eng) {
		t.Errorf("visible %v %v", v, err)
	}
	for _, u := range []config.User{uDora, {Username: "dan", Role: "director", IsAdmin: true}} {
		if v, err := s.Visible(u); !s.SeesAll(u) || !v.All() || err != nil {
			t.Errorf("%s, a director: %v %v", u.Username, v, err)
		}
	}
	// a role in one engagement opens no other
	roleOn(t, s, eng, "ann", MemberLead)
	if u := s.In(uAdmin, eng); s.SeesAll(u) || s.CanSee(u, "beta") {
		t.Error("an admin who leads one engagement sees every one")
	}
	for _, e := range []string{eng, "beta"} {
		if _, err := s.db.AddNotification(db.Notification{User: "ann", Eng: e, Event: "mentioned", Text: e}); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := s.Notifications(uAdmin, false, 10); err != nil || len(l) != 1 || l[0].Eng != eng {
		t.Errorf("notifications %+v %v", l, err)
	}
	if n, err := s.UnreadCount(uAdmin); err != nil || n != 1 {
		t.Errorf("unread %d %v", n, err)
	}
	if _, err := s.Contacts("beta", uAdmin); !errors.Is(err, ErrNotFound) {
		t.Errorf("the contacts of another engagement: %v", err)
	}
	// back on
	if err := s.SetAdminsSeeAll(true, uAdmin); err != nil {
		t.Fatal(err)
	}
	if !s.CanSee(uAdmin, "beta") {
		t.Error("on again: the admin does not see beta")
	}
}

// Only an admin moves the switch, and each change is one line of the log.
func TestSetAdminsSeeAll(t *testing.T) {
	s, _ := withEngagement(t)
	if err := s.SetAdminsSeeAll(false, config.User{Username: "dan", Role: "director"}); !denied(err) {
		t.Errorf("a director who is no admin: %v", err)
	}
	for _, on := range []bool{true, false, false, true} {
		if err := s.SetAdminsSeeAll(on, uAdmin); err != nil {
			t.Fatal(err)
		}
		if got, err := s.AdminsSeeAll(); got != on || err != nil {
			t.Fatalf("%v, want %v (%v)", got, on, err)
		}
	}
	l, err := s.DB().AuditLog(10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range slices.Backward(l) {
		got = append(got, a.Actor+" "+a.Action+" "+a.Detail)
	}
	if want := []string{"ann setting.admin_sight off", "ann setting.admin_sight on"}; !slices.Equal(got, want) {
		t.Errorf("audit %q, want %q", got, want)
	}
	if err := New(s.repo, config.Default(), nil).SetAdminsSeeAll(false, uAdmin); !errors.Is(err, ErrNoDB) {
		t.Errorf("a clone: %v", err)
	}
}

// An admin who sees their own engagements only still creates one, with the
// whole team on it, and adds to that team afterwards.
func TestAdminCreatesAndSees(t *testing.T) {
	s := sightFx(t)
	team, err := s.NewEngagement(Engagement{ID: "gamma", Name: "Gamma"}, []string{"alice"}, uAdmin)
	if err != nil || !slices.Equal(team, []string{"ann", "alice"}) {
		t.Fatalf("team %q %v", team, err)
	}
	if on, err := s.Members("gamma"); err != nil || !slices.Equal(on, []string{"alice", "ann"}) {
		t.Fatalf("members %q %v", on, err)
	}
	if !s.CanSee(uAdmin, "gamma") {
		t.Error("the admin does not see the engagement they made")
	}
	if err := s.AddMembers("gamma", []string{"bob"}, uAdmin); err != nil || !s.CanSee(uBob, "gamma") {
		t.Errorf("adding a member: %v", err)
	}
}

// The team, the roles and the archive of an engagement are an admin's where
// they see it.
func TestAdminManagesOwnTeamsOnly(t *testing.T) {
	s := sightFx(t)
	member(t, s, "beta", "bob")
	acts := func(e string) map[string]error {
		return map[string]error{
			"add":     s.AddMembers(e, []string{"alice"}, uAdmin),
			"lead":    s.SetMemberRole(e, "bob", MemberLead, uAdmin),
			"remove":  s.RemoveMember(e, "bob", uAdmin),
			"archive": s.Archive(e, uAdmin),
		}
	}
	for what, err := range acts("beta") {
		if !denied(err) {
			t.Errorf("%s, not on the team: %v", what, err)
		}
	}
	if on, _ := s.Members("beta"); !slices.Equal(on, []string{"bob"}) || s.Archived("beta") {
		t.Errorf("beta changed: team %q", on)
	}
	member(t, s, eng, "bob")
	for what, err := range acts(eng) {
		if err != nil {
			t.Errorf("%s, on the team: %v", what, err)
		}
	}
	if err := s.SetAdminsSeeAll(true, uAdmin); err != nil {
		t.Fatal(err)
	}
	for what, err := range acts("beta") {
		if err != nil {
			t.Errorf("%s, the switch on: %v", what, err)
		}
	}
}

// Two-factor login stays required of an admin, whatever they see.
func TestAdminSightOffKeepsTwoFactor(t *testing.T) {
	s := sightFx(t)
	if err := s.db.SetSetting(db.RequireTwoFactorKey, FactorAdmins); err != nil {
		t.Fatal(err)
	}
	if on, err := s.RequiresTwoFactor(uAdmin); !on || err != nil {
		t.Errorf("an admin is let off: %v %v", on, err)
	}
}

// The main clone of an admin follows the switch.
func TestAdminSightOffClone(t *testing.T) {
	s, _ := viewFx(t)
	member(t, s, "acme", "ann")
	if v, err := s.MainView(uAdmin, true); v != nil || err != nil {
		t.Fatalf("on: a view %v %v", v, err)
	}
	if err := s.SetAdminsSeeAll(false, uAdmin); err != nil {
		t.Fatal(err)
	}
	tree := treeOf(t, fetchView(t, s, uAdmin))
	if tree["engagements/acme"] == "" || tree["engagements/"+theirs] != "" {
		t.Errorf("the admin's view has %v", tree)
	}
	if v, err := s.MainView(uDora, true); v != nil || err != nil {
		t.Errorf("a director gets a view: %v %v", v, err)
	}
	// clones that show every engagement show them to the admin too
	if err := s.SetHidesEngagements(false, uAdmin); err != nil {
		t.Fatal(err)
	}
	if v, err := s.MainView(uAdmin, true); v != nil || err != nil {
		t.Errorf("clones show all: a view %v %v", v, err)
	}
}

// An author who is an admin loses a finding that moves to a team they are not
// on: the page names them.
func TestAdminSightOffMissingAuthors(t *testing.T) {
	s := sightFx(t)
	ref, err := s.CreateFinding(eng, "XSS", uAdmin.GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	if missing, err := s.MoveInto(ref, "beta"); err != nil || !slices.Equal(missing, []string{"ann"}) {
		t.Errorf("missing %q %v", missing, err)
	}
	if err := s.SetAdminsSeeAll(true, uAdmin); err != nil {
		t.Fatal(err)
	}
	if missing, err := s.MoveInto(ref, "beta"); err != nil || len(missing) != 0 {
		t.Errorf("the switch on: missing %q %v", missing, err)
	}
}
