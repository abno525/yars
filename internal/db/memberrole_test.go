package db

import (
	"maps"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// The step adds the role to teams that are there already: every member keeps
// the role of the account, and a second run changes nothing.
func TestMemberRoleMigration(t *testing.T) {
	const name = "053-member-role"
	if !slices.ContainsFunc(migrations, func(m migration) bool { return m.name == name }) {
		t.Fatalf("no migration %s", name)
	}
	d, _ := open(t)
	if _, err := d.Exec("ALTER TABLE engagement_members DROP COLUMN role"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("INSERT INTO engagement_members(eng, username, joined) VALUES ('acme', 'bob', '2026-01-01T00:00:00Z')"); err != nil {
		t.Fatal(err)
	}
	rerun(t, d, name)
	if role, err := d.MemberRole("acme", "bob"); err != nil || role != "" {
		t.Fatalf("a member of before: %q %v", role, err)
	}
	if err := d.TxFor("acme", func(tx *Tx) error { _, err := tx.SetMemberRole("acme", "bob", "lead"); return err }); err != nil {
		t.Fatal(err)
	}
	rerun(t, d, name)
	if role, err := d.MemberRole("acme", "bob"); err != nil || role != "lead" {
		t.Fatalf("after the step ran again: %q %v", role, err)
	}
}

func TestMemberRoles(t *testing.T) {
	d, _ := open(t)
	for _, eng := range []string{"acme", "beta"} {
		if err := d.AddMembers(eng, "bob", "eve"); err != nil {
			t.Fatal(err)
		}
	}
	set := func(eng, user, role string, want bool) {
		t.Helper()
		before, err := d.SeqFor(eng)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.TxFor("other", func(tx *Tx) error {
			ok, err := tx.SetMemberRole(eng, user, role)
			if ok != want {
				t.Errorf("SetMemberRole(%s, %s, %s) %v", eng, user, role, ok)
			}
			if got, rerr := tx.MemberRole(eng, user); rerr != nil || want && got != role {
				t.Errorf("in the transaction: %q %v", got, rerr)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if after, err := d.SeqFor(eng); err != nil || want && after == before {
			t.Errorf("SetMemberRole(%s, %s) moved no counter (%v)", eng, user, err)
		}
	}
	set("acme", "bob", "lead", true)
	set("beta", "bob", "reviewer", true)
	set("beta", "eve", "lead", true)
	set("beta", "eve", "", true)
	set("acme", "none", "lead", false)
	if role, err := d.MemberRole("acme", "none"); err != nil || role != "" {
		t.Errorf("no member: %q %v", role, err)
	}
	if got, err := d.MemberRoles("bob"); err != nil || !maps.Equal(got, map[string]string{"acme": "lead", "beta": "reviewer"}) {
		t.Errorf("MemberRoles %v %v", got, err)
	}
	if got, err := d.MemberRoles("eve"); err != nil || len(got) != 0 {
		t.Errorf("MemberRoles of a plain member %v %v", got, err)
	}
	if got, err := d.TeamRoles("beta"); err != nil || !maps.Equal(got, map[string]string{"bob": "reviewer"}) {
		t.Errorf("TeamRoles %v %v", got, err)
	}
	// who is on the team already keeps the role, who left has none
	if err := d.AddMembers("acme", "bob"); err != nil {
		t.Fatal(err)
	}
	if role, _ := d.MemberRole("acme", "bob"); role != "lead" {
		t.Errorf("added again: %q", role)
	}
	if err := d.RemoveMember("acme", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers("acme", "bob"); err != nil {
		t.Fatal(err)
	}
	if role, _ := d.MemberRole("acme", "bob"); role != "" {
		t.Errorf("removed and added: %q", role)
	}
}

// Who has a role on a team is read without the accounts that are disabled.
// Disabling and enabling one counts as a change of each engagement it has a
// role in, and of no other.
func TestMembersWithRole(t *testing.T) {
	d, _ := open(t)
	for _, u := range []config.User{{Username: "bob", Role: "reviewer"}, {Username: "eve", Role: "pentester"}} {
		if err := d.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	for _, eng := range []string{"acme", "beta", "gamma"} {
		// ghost is on the teams and has no account
		if err := d.AddMembers(eng, "bob", "eve", "ghost"); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range [][3]string{{"acme", "bob", "lead"}, {"acme", "eve", "lead"}, {"acme", "ghost", "lead"}, {"beta", "eve", "lead"}, {"beta", "bob", "reviewer"}} {
		if err := d.TxFor(m[0], func(tx *Tx) error { _, err := tx.SetMemberRole(m[0], m[1], m[2]); return err }); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, teams map[string][]string) {
		t.Helper()
		got, err := d.MembersWithRole("lead")
		if err != nil || len(got) != len(teams) {
			t.Fatalf("%s: %v %v", when, got, err)
		}
		for eng, names := range teams {
			var have []string
			for _, u := range got[eng] {
				have = append(have, u.Username+" "+u.Role)
			}
			if !slices.Equal(have, names) {
				t.Errorf("%s: %s has %v, want %v", when, eng, have, names)
			}
		}
	}
	seqs := func() (out [3]int64) {
		t.Helper()
		for i, eng := range []string{"acme", "beta", "gamma"} {
			var err error
			if out[i], err = d.SeqFor(eng); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	want("all enabled", map[string][]string{"acme": {"bob reviewer", "eve pentester"}, "beta": {"eve pentester"}})
	for _, on := range []bool{true, false} {
		before := seqs()
		if err := d.SetDisabled("eve", on); err != nil {
			t.Fatal(err)
		}
		if after := seqs(); after[0] == before[0] || after[1] == before[1] || after[2] != before[2] {
			t.Errorf("disabled %v: the counters %v, before %v", on, after, before)
		}
		if on {
			want("eve disabled", map[string][]string{"acme": {"bob reviewer"}})
		}
	}
	want("enabled again", map[string][]string{"acme": {"bob reviewer", "eve pentester"}, "beta": {"eve pentester"}})
}
