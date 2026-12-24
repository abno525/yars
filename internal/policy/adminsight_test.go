package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// An admin who is no director and sees their own engagements only pushes to
// those, is a co-author there, and reads no ID of another in a refusal.
func TestPolicyAdminSightOff(t *testing.T) {
	sam := config.User{Username: "sam", Role: "pentester", IsAdmin: true}
	with := func(f *fx) *fx {
		f.c.Users = append(slices.Clone(users), sam)
		return f
	}
	edit := put(fdir+"/attachments/a.txt", "x")
	const team, coTeam = "you are not on the team of engagement acme", "co_authors: sam is not an enabled account"

	f := with(newFx(t))
	if ps := f.push("sam", edit); len(ps) != 0 {
		t.Errorf("without the setting: %v", ps)
	}
	f.reclone()
	if ps := f.push("alice", coAuthors("sam")); len(ps) != 0 {
		t.Errorf("a co-author, without the setting: %v", ps)
	}
	if err := f.st.SetAdminsSeeAll(false, sam); err != nil {
		t.Fatal(err)
	}
	f.reclone()
	if ps := f.push("sam", edit); !has(ps, team) {
		t.Errorf("not on the team: %v", ps)
	}
	f.reclone()
	if ps := f.push("alice", coAuthors("sam")); !has(ps, coTeam) {
		t.Errorf("a co-author who is not on the team: %v", ps)
	}
	f.reclone()
	if ps := f.push("dora", edit); len(ps) != 0 {
		t.Errorf("a director: %v", ps)
	}

	// a name that is in use: IDs of their own engagements, a count of the rest
	if err := f.st.UpdateSection("acme", "F-001-sqli", "Impact", "Full read.", "", user("alice")); err != nil {
		t.Fatal(err)
	}
	f.on("")
	drop := put(".yars/config.yaml", "sections: [Description, Steps to Reproduce, Remediation, References]\n")
	want := `section "Impact" is still used by: 1 in other engagements. Change those findings first, then remove the name.`
	if ps := f.push("sam", drop); !has(ps, want) || strings.Contains(strings.Join(ps, " "), "acme") {
		t.Errorf("a name in use: %v", ps)
	}
	// findings that cannot be read are not placed either
	findings := filepath.Join(f.srv.Dir, "engagements", "acme", "findings")
	if err := os.Rename(findings, findings+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(findings, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.reclone()
	if ps := f.push("sam", drop); !has(ps, "server: the findings of another engagement cannot be read") || strings.Contains(strings.Join(ps, " "), "acme") {
		t.Errorf("findings that cannot be read: %v", ps)
	}
	if err := os.Remove(findings); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(findings+".away", findings); err != nil {
		t.Fatal(err)
	}

	if err := f.st.DB().AddMembers("acme", "sam"); err != nil {
		t.Fatal(err)
	}
	f.reclone()
	if ps := f.push("sam", drop); !has(ps, "is still used by: acme/F-001. Change") {
		t.Errorf("a name in use on their team: %v", ps)
	}
	f.on("acme")
	if ps := f.push("sam", edit); len(ps) != 0 {
		t.Errorf("on the team: %v", ps)
	}
}
