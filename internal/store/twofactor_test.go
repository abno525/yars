package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// factorFor adds the account, with a second factor when on, and returns it as
// it is stored.
func factorFor(t *testing.T, s *Store, u config.User, on bool) config.User {
	t.Helper()
	if err := s.DB().AddUser(u); err != nil {
		t.Fatal(err)
	}
	if on {
		if err := s.DB().SetTwoFactor(u, "sealed", 0, nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	u, ok, err := s.DB().User(u.Username)
	if err != nil || !ok || u.TwoFactor != on {
		t.Fatalf("%+v %v %v", u, ok, err)
	}
	return u
}

// Who has to set up two-factor login: nobody without the setting, which is
// what a server has after an upgrade.
func TestRequireTwoFactorWho(t *testing.T) {
	who := map[string]config.User{
		"pentester":        {Username: "p", Role: "pentester"},
		"reviewer":         {Username: "r", Role: "reviewer"},
		"director":         {Username: "d", Role: "director"},
		"admin":            {Username: "a", Role: "director", IsAdmin: true},
		"pentester, admin": {Username: "pa", Role: "pentester", IsAdmin: true},
		"a lead":           {Username: "l", Role: "pentester"},
		"reviewer there":   {Username: "rt", Role: "pentester"},
	}
	everyone := []string{"a lead", "admin", "director", "pentester", "pentester, admin", "reviewer", "reviewer there"}
	std, _ := newStore(t)
	simple, _ := newSimpleStore(t)
	for _, s := range []*Store{std, simple} {
		roleOn(t, s, eng, "l", MemberLead)
		roleOn(t, s, eng, "rt", MemberReviewer)
	}
	for _, c := range []struct {
		name  string
		s     *Store
		value string
		want  []string
	}{
		{"standard, unset", std, "", nil},
		{"standard", std, FactorOff, nil},
		{"standard", std, FactorAdmins, []string{"a lead", "admin", "director", "pentester, admin"}},
		{"standard", std, FactorAll, everyone},
		{"standard, a word this version does not know", std, "some", everyone},
		{"simple, unset", simple, "", nil},
		{"simple", simple, FactorAdmins, []string{"admin", "pentester, admin"}},
		{"simple", simple, FactorAll, everyone},
	} {
		if err := c.s.DB().SetSetting(db.RequireTwoFactorKey, c.value); err != nil {
			t.Fatal(err)
		}
		var must, needs []string
		for name, u := range who {
			if on, err := c.s.RequiresTwoFactor(u); err != nil {
				t.Fatal(err)
			} else if on {
				must = append(must, name)
			}
			if on, err := c.s.NeedsTwoFactor(u); err != nil {
				t.Fatal(err)
			} else if on {
				needs = append(needs, name)
			}
			// with one on there is nothing to set up
			u.TwoFactor = true
			if on, err := c.s.NeedsTwoFactor(u); on || err != nil {
				t.Errorf("%s, %q: %s has it and needs it (%v)", c.name, c.value, name, err)
			}
		}
		slices.Sort(must)
		slices.Sort(needs)
		if !slices.Equal(must, c.want) || !slices.Equal(needs, c.want) {
			t.Errorf("%s, %q: required %q, to set up %q, want %q", c.name, c.value, must, needs, c.want)
		}
	}
	// a clone has no accounts and no setting
	if on, err := New(std.repo, std.Config(), nil).NeedsTwoFactor(who["admin"]); on || err != nil {
		t.Errorf("without a database: %v %v", on, err)
	}
	std.DB().Close()
	if _, err := std.NeedsTwoFactor(who["admin"]); err == nil {
		t.Error("a database that does not answer: no error")
	}
}

// Only an admin whose own second factor is on requires it: whoever switches it
// on can still log in.
func TestSetTwoFactorRule(t *testing.T) {
	s, _ := newStore(t)
	if v, err := s.TwoFactorRule(); v != FactorOff || err != nil {
		t.Fatalf("unset: %q %v", v, err)
	}
	ann := factorFor(t, s, config.User{Username: "ann", Role: "pentester", IsAdmin: true}, true)
	bare := factorFor(t, s, config.User{Username: "abe", Role: "director", IsAdmin: true}, false)
	dora := factorFor(t, s, uDora, true)
	var denied *workflow.Denied
	if err := s.SetTwoFactorRule(FactorAll, dora); !errors.As(err, &denied) {
		t.Errorf("a director who is no admin: %v", err)
	}
	for _, v := range []string{FactorAdmins, FactorAll} {
		if err := s.SetTwoFactorRule(v, bare); !errors.Is(err, ErrOwnFactorFirst) {
			t.Errorf("%s by an admin without one: %v", v, err)
		}
	}
	for _, v := range []string{"", "some", "All"} {
		if err := s.SetTwoFactorRule(v, ann); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("%q: %v", v, err)
		}
	}
	if v, _ := s.TwoFactorRule(); v != FactorOff {
		t.Fatalf("a refused change: %q", v)
	}
	// one that was reset since the request read the account counts as none
	if _, err := s.DB().DropTwoFactor("ann", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTwoFactorRule(FactorAll, ann); !errors.Is(err, ErrOwnFactorFirst) {
		t.Errorf("after a reset: %v", err)
	}
	if err := s.DB().SetTwoFactor(ann, "sealed", 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{FactorOff, FactorAdmins, FactorAdmins, FactorAll, FactorOff} {
		if err := s.SetTwoFactorRule(v, ann); err != nil {
			t.Fatal(err)
		}
		if got, err := s.TwoFactorRule(); got != v || err != nil {
			t.Fatalf("%q, want %q (%v)", got, v, err)
		}
	}
	// switching it off needs no second factor
	if err := s.DB().SetSetting(db.RequireTwoFactorKey, FactorAdmins); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTwoFactorRule(FactorOff, bare); err != nil {
		t.Errorf("off, by an admin without one: %v", err)
	}
	l, err := s.DB().AuditLog(10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range slices.Backward(l) {
		got = append(got, a.Actor+" "+a.Action+" "+a.Detail)
	}
	if want := []string{"ann setting.2fa admins", "ann setting.2fa all", "ann setting.2fa off", "abe setting.2fa off"}; !slices.Equal(got, want) {
		t.Errorf("audit %q, want %q", got, want)
	}
}
