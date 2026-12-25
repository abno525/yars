package store

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"image/color"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// Every engagement of rolesStore has these findings, all by alice, bob their
// reviewer.
const (
	actDraft    = "F-001-draft"
	actVerified = "F-002-verified" // in verification, signed off by bob
	actComplete = "F-003-complete" // with a file
)

// rolesStore has the engagements eng and beta with the same findings. lena,
// whose account is a pentester's, has role in eng and is a plain member of
// beta.
func rolesStore(t *testing.T, role string) *Store {
	t.Helper()
	s, _ := withEngagement(t)
	secondEng(t, s)
	accounts(t, s, []config.User{uLena, uAlice, uBob, uCarol, uDora, {Username: "pen2", Role: "pentester"}})
	for _, e := range []string{eng, "beta"} {
		if err := s.db.AddMembers(e, "alice", "bob", "carol", "lena"); err != nil {
			t.Fatal(err)
		}
		for i, title := range []string{"Draft", "Verified", "Complete"} {
			f, err := s.CreateFinding(e, title, alice)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateSeverity(e, f.Dir, "high", "", alice); err != nil {
				t.Fatal(err)
			}
			if i == 2 {
				if _, err := s.AddAttachment(e, f.Dir, "shot.png", pngBytes(t, color.White), alice); err != nil {
					t.Fatal(err)
				}
			}
			ref, err := s.Finding(e, f.Dir)
			if err != nil {
				t.Fatal(err)
			}
			st := db.State{Status: "draft", Reviewers: []db.Reviewer{{Name: "bob"}}}
			if i > 0 {
				st = db.State{Status: "verification", Reviewers: []db.Reviewer{{Name: "bob", ClearedHash: ref.Full, SignedHash: ref.Full}}}
			}
			if i == 2 {
				st.Status, st.ApprovedHash = "complete", ref.Full
			}
			if err := s.db.TxFor(e, func(tx *db.Tx) error { return tx.PutState(e, ref.F.Meta.ID, st) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	roleOn(t, s, eng, "lena", role)
	return s
}

// act is one thing a role is asked for, done by u in engagement e.
type act struct {
	name string
	do   func(s *Store, e string, u config.User) error
	// then is what a lead gets instead of nil: the role was enough, something
	// else is not there
	then error
}

// refusedUnless is a *workflow.Denied unless ok.
func refusedUnless(ok bool) error {
	if ok {
		return nil
	}
	return &workflow.Denied{Reason: "no"}
}

// fixing lets a fix of the finding run until it is cancelled.
func fixing(s *Store, e, fid string) {
	key := checkKey(e, fid)
	s.setRunning(key, fixRun, false)
	close(s.newStop(key, context.Background()).done)
}

// leadActs are all the things a director does in one engagement that a lead
// does there too.
var leadActs = []act{
	{name: "approve", do: func(s *Store, e string, u config.User) error {
		return s.Transition(e, actVerified, workflow.Approve, "", u)
	}},
	{name: "submit somebody's draft", do: func(s *Store, e string, u config.User) error {
		return s.Transition(e, actDraft, workflow.Submit, "", u)
	}},
	{name: "withdraw a complete one", do: func(s *Store, e string, u config.User) error {
		return s.Withdraw(e, actComplete, WithdrawAs{Type: "other"}, "why", u, nil)
	}},
	{name: "edit a complete one", do: func(s *Store, e string, u config.User) error {
		return s.UpdateSection(e, actComplete, "Impact", "More.", "", u)
	}},
	{name: "add a file to a complete one", do: func(s *Store, e string, u config.User) error {
		_, err := s.AddAttachment(e, actComplete, "req.txt", []byte("GET / HTTP/1.1\r\n"), u)
		return err
	}},
	{name: "set the result of a complete one", then: ErrInvalidValue, do: func(s *Store, e string, u config.User) error {
		return s.SetRetestResult(e, actComplete, "fixed", u)
	}},
	{name: "mark exported", do: func(s *Store, e string, u config.User) error {
		return s.MarkExported(e, actComplete, "jira", "", "", u)
	}},
	{name: "set reviewers", do: func(s *Store, e string, u config.User) error {
		return s.SetReviewers(e, actDraft, []string{"carol"}, u)
	}},
	{name: "add a reviewer", do: func(s *Store, e string, u config.User) error {
		return s.AddReviewers(e, actDraft, []string{"carol"}, u)
	}},
	{name: "set co-authors", do: func(s *Store, e string, u config.User) error {
		return s.SetCoAuthors(e, actDraft, "", []string{"lena"}, u)
	}},
	{name: "review", do: func(s *Store, e string, u config.User) error {
		ref, err := s.Finding(e, actDraft)
		if err != nil {
			return err
		}
		team, err := s.Team(e, []config.User{u})
		return errors.Join(err, refusedUnless(len(team) == 1 && workflow.ReviewerCandidate(team[0], ref.F.Meta)))
	}},
	{name: "dismiss an error", do: func(s *Store, e string, u config.User) error {
		ref, err := s.Finding(e, actComplete)
		if err != nil {
			return err
		}
		return refusedUnless(s.CanDismiss(u, e, ref.F.Meta, "error"))
	}},
	{name: "cancel a fix", do: func(s *Store, e string, u config.User) error {
		fixing(s, e, "F-003")
		return s.CancelRun(e, actComplete, u)
	}},
	{name: "start a fix", do: func(s *Store, e string, u config.User) error {
		err := s.StartFix(e, actComplete, u)
		if err == nil || !strings.Contains(err.Error(), "Fix with AI works on") { // asked after the role
			return err
		}
		return nil
	}},
	{name: "write a fix", do: func(s *Store, e string, u config.User) error {
		err := s.fixWrite(e, actComplete, fixPart{"section", "Impact"}, "x", "", u)
		if err == nil || strings.HasSuffix(err.Error(), "is complete now") { // asked after the role
			return nil
		}
		return err
	}},
	{name: "merge", do: func(s *Store, e string, u config.User) error { return s.Merge(e, actDraft, actVerified, u) }},
	{name: "purge from the history", do: func(s *Store, e string, u config.User) error {
		return s.PurgeFromHistory(e, actComplete, "shot.png", u)
	}},
	{name: "purge a report picture", then: ErrNotFound, do: func(s *Store, e string, u config.User) error {
		return s.PurgeReportAttachment(e, "shot.png", u)
	}},
	{name: "purge evidence", then: ErrNotFound, do: func(s *Store, e string, u config.User) error {
		return s.PurgeEvidence(e, actComplete, "cap.pcap", u)
	}},
	{name: "change the settings", do: func(s *Store, e string, u config.User) error {
		g, err := s.Engagement(e)
		if err != nil {
			return err
		}
		g.Client = "New"
		return s.UpdateEngagement(g, u)
	}},
	{name: "switch AI off", do: func(s *Store, e string, u config.User) error { return s.SetEngagementAI(e, false, u) }},
	{name: "issue a report", do: func(s *Store, e string, u config.User) error {
		n := draftIssue("0.1", 0)
		n.Eng = e
		_, err := s.AddIssue(context.Background(), n, u)
		return err
	}},
	{name: "remove an issued report", do: func(s *Store, e string, u config.User) error {
		n := draftIssue("0.1", 0)
		n.Eng = e
		if _, err := s.AddIssue(context.Background(), n, uDora); err != nil && !errors.Is(err, ErrIssueTaken) {
			return err
		}
		return s.RemoveIssue(e, "0.1", u)
	}},
	{name: "remove a colleague's scan", then: ErrNotFound, do: func(s *Store, e string, u config.User) error {
		if !s.CanRemoveScan(u, e, ScanImport{By: "alice"}) {
			return refusedUnless(false)
		}
		return s.RemoveScan(e, 1, u)
	}},
	{name: "dismiss a template version", then: ErrNotFound, do: func(s *Store, e string, u config.User) error {
		return s.DismissTemplate(e, actDraft, "c0ffee", u)
	}},
	{name: "add a member", do: func(s *Store, e string, u config.User) error { return s.AddMembers(e, []string{"pen2"}, u) }},
	{name: "remove a member", do: func(s *Store, e string, u config.User) error { return s.RemoveMember(e, "carol", u) }},
	{name: "make a reviewer", do: func(s *Store, e string, u config.User) error {
		return s.SetMemberRole(e, "alice", MemberReviewer, u)
	}},
	{name: "archive", do: func(s *Store, e string, u config.User) error { return s.Archive(e, u) }},
	{name: "reopen", do: func(s *Store, e string, u config.User) error {
		if err := s.Archive(e, uDora); err != nil {
			return err
		}
		return s.Unarchive(e, u)
	}},
}

// A lead does in their engagement what a director does there.
func TestLeadMayThere(t *testing.T) {
	for _, a := range leadActs {
		t.Run(a.name, func(t *testing.T) {
			s := rolesStore(t, MemberLead)
			if err := a.do(s, eng, uLena); !errors.Is(err, a.then) {
				t.Errorf("%v, want %v", err, a.then)
			}
		})
	}
}

// The same account is a plain member in the next engagement: refused, also
// when it comes with the role of the first.
func TestLeadMayNotElsewhere(t *testing.T) {
	for _, a := range leadActs {
		t.Run(a.name, func(t *testing.T) {
			s := rolesStore(t, MemberLead)
			for what, u := range map[string]config.User{"the account": uLena, "with the role of another engagement": s.In(uLena, eng)} {
				if err := a.do(s, "beta", u); !denied(err) {
					t.Errorf("%s: %v", what, err)
				}
				if a.name == "reopen" { // archived by now
					break
				}
			}
		})
	}
}

// Team is who can open the engagement, each with the role of that team: no
// disabled account, nobody of another team, and no role brought along.
func TestTeam(t *testing.T) {
	s := rolesStore(t, MemberLead)
	off := uBob
	off.Disabled = true
	lena := uLena
	lena.EngRole = "reviewer" // from another engagement
	users := []config.User{lena, uAlice, off, uDora, {Username: "pen2", Role: "pentester"}, uAdmin}
	for e, want := range map[string]string{eng: "[lena:director alice: dora: ann:]", "beta": "[lena: alice: dora: ann:]", "none": "[dora: ann:]"} {
		team, err := s.Team(e, users)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, u := range team {
			got = append(got, u.Username+":"+u.EngRole)
			if sees, err := s.Sees(u, e); err != nil || !sees || s.In(u, e) != u {
				t.Errorf("%s in %s is not as Sees and In have it: %v %v", u.Username, e, sees, err)
			}
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%s: %v, want %s", e, got, want)
		}
	}
	if err := s.SetAdminsSeeAll(false, uAdmin); err != nil {
		t.Fatal(err)
	}
	if team, err := s.Team(eng, []config.User{uAdmin}); err != nil || len(team) != 0 {
		t.Errorf("an admin who sees their own teams only: %v %v", team, err)
	}
	if _, err := s.db.Exec("ALTER TABLE engagement_members RENAME TO away"); err != nil {
		t.Fatal(err)
	}
	if team, err := s.Team(eng, users); err == nil || team != nil {
		t.Errorf("a team that cannot be read: %v", team)
	}
}

// A reviewer there reviews there, and is no director.
func TestReviewerThere(t *testing.T) {
	s := rolesStore(t, MemberReviewer)
	ref, err := s.Finding(eng, actDraft)
	if err != nil {
		t.Fatal(err)
	}
	m := ref.F.Meta
	for e, want := range map[string]bool{eng: true, "beta": false} {
		if team, err := s.Team(e, []config.User{uLena}); err != nil || len(team) != 1 || workflow.ReviewerCandidate(team[0], m) != want {
			t.Errorf("reviews in %s: want %v (%v %v)", e, want, team, err)
		}
	}
	if !s.CanDismiss(uLena, eng, m, "error") || s.CanDismiss(uLena, "beta", m, "error") {
		t.Error("may dismiss an error here, or there too")
	}
	// a reviewer adds others, never themselves
	if err := s.AddReviewers(eng, actDraft, []string{"carol"}, uLena); err != nil {
		t.Error(err)
	}
	if err := s.AddReviewers(eng, actDraft, []string{"lena"}, uLena); !denied(err) {
		t.Errorf("assigned themselves: %v", err)
	}
	if err := s.AddReviewers("beta", actDraft, []string{"carol"}, uLena); !denied(err) {
		t.Errorf("in the other engagement: %v", err)
	}
	if err := s.AddReviewers(eng, actVerified, []string{"lena"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, actVerified, workflow.Clear, "", uLena); err != nil {
		t.Errorf("sign off: %v", err)
	}
	for what, err := range map[string]error{
		"approve": s.Transition(eng, actVerified, workflow.Approve, "", uLena),
		"edit":    s.UpdateSection(eng, actComplete, "Impact", "x", "", uLena),
		"team":    s.AddMembers(eng, []string{"pen2"}, uLena),
		"archive": s.Archive(eng, uLena),
	} {
		if !denied(err) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// taken away: the sign-off that was given stays
	if err := s.SetMemberRole(eng, "lena", "", uDora); err != nil {
		t.Fatal(err)
	}
	if ref, err = s.Finding(eng, actVerified); err != nil || !slices.Contains(ref.F.Meta.ClearedBy, "lena") {
		t.Errorf("signed off by %v %v", ref.F.Meta.ClearedBy, err)
	}
}

// Four eyes stay: a lead does not approve on their own sign-off.
func TestLeadFourEyes(t *testing.T) {
	s := rolesStore(t, MemberLead)
	if err := s.SetReviewers(eng, actVerified, []string{"lena"}, uLena); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, actVerified, workflow.Clear, "", uLena); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, actVerified, workflow.Approve, "", uLena); !denied(err) {
		t.Errorf("approved on their own sign-off: %v", err)
	}
}

// Only a director or an admin makes a lead, and nobody else takes one away.
func TestLeadCannotMakeLead(t *testing.T) {
	s := rolesStore(t, MemberLead)
	roleOn(t, s, eng, "carol", MemberLead)
	admin := config.User{Username: "ann", Role: "pentester", IsAdmin: true}
	for _, c := range []struct {
		what, user, role string
		u                config.User
		ok               bool
	}{
		{"a lead makes a lead", "alice", MemberLead, uLena, false},
		{"a lead changes another lead", "carol", MemberReviewer, uLena, false},
		{"a lead steps down", "lena", "", uLena, false},
		{"a lead makes a reviewer", "alice", MemberReviewer, uLena, true},
		{"and takes it back", "alice", "", uLena, true},
		{"a member", "alice", MemberReviewer, uAlice, false},
		{"a reviewer", "alice", MemberReviewer, uBob, false},
		{"an admin makes a lead", "alice", MemberLead, admin, true},
		{"a director makes a reviewer of a lead", "alice", MemberReviewer, uDora, true},
	} {
		err := s.SetMemberRole(eng, c.user, c.role, c.u)
		if c.ok && err != nil || !c.ok && !denied(err) {
			t.Errorf("%s: %v", c.what, err)
		}
		got, _ := s.db.MemberRole(eng, c.user)
		if (got == c.role) != c.ok {
			t.Errorf("%s: the role is %q", c.what, got)
		}
	}
	for _, n := range []string{"carol", "lena"} {
		if err := s.RemoveMember(eng, n, uLena); !denied(err) {
			t.Errorf("a lead removed %s: %v", n, err)
		}
		if on, _ := s.db.IsMember(eng, n); !on {
			t.Errorf("%s is off the team", n)
		}
	}
	if err := s.RemoveMember(eng, "carol", uDora); err != nil {
		t.Error(err)
	}
}

func TestSetMemberRole(t *testing.T) {
	s := rolesStore(t, "")
	if err := s.SetMemberRole(eng, "bob", "director", uDora); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("an unknown role: %v", err)
	}
	if err := s.SetMemberRole(eng, "pen2", MemberLead, uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("not on the team: %v", err)
	}
	if err := s.SetMemberRole("none", "bob", MemberLead, uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("no engagement: %v", err)
	}
	before, err := s.db.SeqFor(eng)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetMemberRole(eng, "bob", MemberLead, uDora); err != nil {
		t.Fatal(err)
	}
	if after, _ := s.db.SeqFor(eng); after == before {
		t.Error("the change moved no counter: a kept inbox stays as it was")
	}
	// the same again is no change
	if err := s.SetMemberRole(eng, "bob", MemberLead, uDora); err != nil {
		t.Fatal(err)
	}
	l, err := s.db.AuditLog(5)
	if err != nil || len(l) != 1 || l[0].Action != "eng.member.role" || l[0].Actor != "dora" || l[0].Target != eng || l[0].Detail != "bob: lead" {
		t.Errorf("audit %+v %v", l, err)
	}
	if err := s.SetMemberRole(eng, "bob", "", uDora); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.db.AuditLog(1); len(l) != 1 || l[0].Detail != "bob: as account" {
		t.Errorf("audit %+v", l)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMemberRole(eng, "bob", MemberLead, uDora); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
	simple, _ := newSimpleStore(t)
	if err := simple.db.AddMembers(eng, "ben"); err != nil {
		t.Fatal(err)
	}
	if err := simple.SetMemberRole(eng, "ben", MemberLead, sAnna); !denied(err) || err.Error() != "the simple workflow has no roles" {
		t.Errorf("simple workflow: %v", err)
	}
	if err := New(s.repo, config.Default(), nil).SetMemberRole(eng, "bob", MemberLead, uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("a clone: %v", err)
	}
}

// What makes or ends an engagement stays with directors: a retest is an
// engagement of its own, and nothing brings a deleted one back.
func TestLeadCannotRetest(t *testing.T) {
	s := rolesStore(t, MemberLead)
	for what, u := range map[string]config.User{"the account": uLena, "with the role": s.In(uLena, eng)} {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{actComplete}, "", u); !denied(err) || err.Error() != "only a director can start a retest" {
			t.Errorf("%s: %v", what, err)
		}
		if _, err := s.NewEngagement(Engagement{ID: "gamma", Name: "Gamma"}, nil, u); !denied(err) {
			t.Errorf("%s: a new engagement: %v", what, err)
		}
	}
	if err := s.Archive(eng, uLena); err != nil {
		t.Fatal(err)
	}
	m, err := s.EngMeta(eng)
	if err != nil {
		t.Fatal(err)
	}
	for what, u := range map[string]config.User{"the account": uLena, "with the role": s.In(uLena, eng)} {
		if err := s.DeleteEngagement(eng, m.ArchivedAt, func() (config.User, error) { return u, nil }); !denied(err) || err.Error() != "only a director can delete an engagement" {
			t.Errorf("%s deleted it: %v", what, err)
		}
	}
}

// A finding moves between two engagements: a lead of one alone may not, and is
// told the same whether the other exists or not.
func TestLeadMoves(t *testing.T) {
	const both = "only a director or a lead of both engagements can move a finding"
	s := rolesStore(t, MemberLead)
	for _, to := range []string{"beta", "none"} {
		if _, err := s.MoveFinding(eng, actDraft, to, true, uLena); !denied(err) || err.Error() != both {
			t.Errorf("a lead of the first, to %s: %v", to, err)
		}
		if _, err := s.MoveFinding("beta", actDraft, eng, true, uLena); !denied(err) || err.Error() != "only a director or a lead of both engagements can move a finding" {
			t.Errorf("a lead of the second alone: %v", err)
		}
	}
	ref, err := s.Finding(eng, actDraft)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := s.MoveTargets(ref, uLena); err != nil || len(l) != 0 {
		t.Errorf("engagements to choose from: %+v %v", l, err)
	}
	if err := s.CreateEngagement(Engagement{ID: "secret", Name: "Secret"}, alice); err != nil {
		t.Fatal(err)
	}
	roleOn(t, s, "beta", "lena", MemberLead)
	if l, err := s.MoveTargets(ref, uLena); err != nil || len(l) != 1 || l[0].ID != "beta" {
		t.Errorf("engagements to choose from: %+v %v", l, err)
	}
	if l, err := s.MoveTargets(ref, uDora); err != nil || len(l) != 2 {
		t.Errorf("a director's: %+v %v", l, err)
	}
	if at, err := s.MoveFinding(eng, actDraft, "beta", true, uLena); err != nil || at.EngID != "beta" || at.F.Meta.ID != "F-004" {
		t.Errorf("a lead of both: %+v %v", at, err)
	}
}

// What keeps a finding or an engagement as it is names no engagement that a
// lead may not see.
func TestLeadReadsNoOtherEngagement(t *testing.T) {
	s := rolesStore(t, MemberLead)
	if err := s.CreateRetest(Engagement{ID: "rt-secret", Name: "RT"}, eng, []string{actComplete}, "", uDora); err != nil {
		t.Fatal(err)
	}
	// the finding is open again, with its copy still in the retest
	if err := s.Transition(eng, actComplete, workflow.Reopen, "again", uDora); err != nil {
		t.Fatal(err)
	}
	ref, err := s.Finding(eng, actComplete)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.RemoveMember("rt-secret", "lena"); err != nil {
		t.Fatal(err)
	}
	if err := s.MoveBlock(ref, uLena); !denied(err) || err.Error() != "F-003 has a copy in a retest; it stays here" {
		t.Errorf("a copy: %v", err)
	}
	if err := s.MoveBlock(ref, uDora); !denied(err) || !strings.Contains(err.Error(), "rt-secret") {
		t.Errorf("a director: %v", err)
	}
	// a move out of an engagement lena is not on is not finished, into hers
	if err := s.CreateEngagement(Engagement{ID: "secret", Name: "Secret"}, alice); err != nil {
		t.Fatal(err)
	}
	open := func(m db.Move) {
		t.Helper()
		if err := s.db.TxFor(m.FromEng, func(tx *db.Tx) error { return tx.PutMove(m) }); err != nil {
			t.Fatal(err)
		}
	}
	open(db.Move{FromEng: "secret", FromFid: "F-077", FromDir: "F-077-x", ToEng: eng, ToFid: "F-009", ToDir: "F-009-x", By: "dora", At: "2026-12-24T10:00:00Z"})
	if err := s.Archive(eng, uLena); !denied(err) || strings.Contains(err.Error(), "F-077") || strings.Contains(err.Error(), "secret") {
		t.Errorf("archive: %v", err)
	}
	if err := s.Archive(eng, uDora); !denied(err) || !strings.Contains(err.Error(), "F-077") {
		t.Errorf("a director archives: %v", err)
	}
	// a move of hers that a director began, to one she is not on
	open(db.Move{FromEng: eng, FromFid: "F-001", FromDir: actDraft, ToEng: "secret", ToFid: "F-001", ToDir: "F-001-draft", By: "dora", At: "2026-12-24T10:00:00Z"})
	roleOn(t, s, "beta", "lena", MemberLead)
	const ask = "the move of F-001 is not finished; ask a director"
	if _, err := s.MoveFinding(eng, actDraft, "beta", true, uLena); !denied(err) || err.Error() != ask {
		t.Errorf("an open move: %v", err)
	}
	// nor is it theirs to end with a plain place on that team
	if err := s.db.AddMembers("secret", "lena"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MoveFinding(eng, actDraft, "beta", true, uLena); !denied(err) || err.Error() != ask {
		t.Errorf("an open move to a team she is on: %v", err)
	}
	if _, err := s.MoveFinding(eng, actDraft, "beta", true, uDora); !denied(err) || !strings.Contains(err.Error(), "secret") {
		t.Errorf("an open move, a director: %v", err)
	}
}

// An engagement with an open move is not archived; who cannot press Move again
// is told to ask.
func TestLeadArchivesWithOpenMove(t *testing.T) {
	s := rolesStore(t, MemberLead)
	m := db.Move{FromEng: eng, FromFid: "F-001", FromDir: actDraft, ToEng: "beta", ToFid: "F-004", ToDir: "F-004-draft", By: "dora", At: "2026-12-24T10:00:00Z"}
	if err := s.db.TxFor(m.FromEng, func(tx *db.Tx) error { return tx.PutMove(m) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uLena); !denied(err) || err.Error() != "the move of F-001 is not finished; ask a director" {
		t.Errorf("a lead of one: %v", err)
	}
	roleOn(t, s, "beta", "lena", MemberLead)
	if err := s.Archive(eng, uLena); !denied(err) || err.Error() != "the move of F-001 is not finished; press Move again first" {
		t.Errorf("a lead of both: %v", err)
	}
}

// Who left the team has no role, nor when they come back.
func TestRemovedLead(t *testing.T) {
	s := rolesStore(t, MemberLead)
	if err := s.RemoveMember(eng, "lena", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, actVerified, workflow.Approve, "", uLena); !denied(err) {
		t.Errorf("off the team: %v", err)
	}
	if err := s.AddMembers(eng, []string{"lena"}, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, actVerified, workflow.Approve, "", uLena); !denied(err) {
		t.Errorf("back on it: %v", err)
	}
}

// lateLinter runs during, once, in the middle of a check.
type lateLinter struct{ during func() }

// Rules has no rule on: no check has to run first.
func (l *lateLinter) Rules() *rules.Set { return &rules.Set{} }

func (l *lateLinter) Lint(context.Context, *finding.Finding, rules.Kind) []rules.Violation {
	if f := l.during; f != nil {
		l.during = nil
		f()
	}
	return nil
}

// A role taken away while the rules run does not carry the step through.
func TestRoleTakenWhileChecksRun(t *testing.T) {
	s := rolesStore(t, MemberLead)
	s.Linter = &lateLinter{during: func() {
		if err := s.SetMemberRole(eng, "lena", "", uDora); err != nil {
			t.Error(err)
		}
	}}
	if err := s.Transition(eng, actVerified, workflow.Approve, "", uLena); !denied(err) || err.Error() != "only a director or a lead can approve" {
		t.Errorf("approved without the role: %v", err)
	}
	if role, _ := s.db.MemberRole(eng, "lena"); role != "" {
		t.Fatal("the role was not taken away: the test shows nothing")
	}
}

// The team of a retest is the source's, with its roles.
func TestRetestKeepsRoles(t *testing.T) {
	s := rolesStore(t, MemberLead)
	roleOn(t, s, eng, "alice", MemberReviewer)
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{actComplete}, "pen2", uDora); err != nil {
		t.Fatal(err)
	}
	got, err := s.db.TeamRoles("rt")
	if err != nil || fmt.Sprint(got) != fmt.Sprint(map[string]string{"lena": MemberLead, "alice": MemberReviewer}) {
		t.Errorf("roles %v %v", got, err)
	}
	if err := s.Archive("rt", uLena); err != nil {
		t.Errorf("a lead of the retest: %v", err)
	}
}

// A lead's issue has the lead's name; a reviewer takes none back.
func TestLeadIssues(t *testing.T) {
	s := rolesStore(t, MemberLead)
	n := draftIssue("0.1", 0)
	r, err := s.AddIssue(t.Context(), n, uLena)
	if err != nil || r.By != "lena" {
		t.Fatalf("%+v %v", r, err)
	}
	if err := s.SetMemberRole(eng, "lena", MemberReviewer, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveIssue(eng, "0.1", uLena); !denied(err) {
		t.Errorf("a reviewer removed it: %v", err)
	}
}

// noRoleAsked are the functions that ask for a role without In, and why.
var noRoleAsked = map[string]string{
	"CreateRetestWith": "it makes an engagement: the account's role",
	"DeleteEngagement": "nothing brings it back: the account's role",
	"MoveTargets":      "InEach gives it the role of each engagement",
}

// Every function here that asks what a role may names In (or actorIn, inTx),
// or is in the list with its reason: a new one that forgets it would refuse a
// lead, and one that takes a role along from a page would let one in.
func TestNoDirectorCheckWithoutIn(t *testing.T) {
	asks := []string{"AtLeast", "CanEdit", "CanAssign", "CanAddReviewers", "CanAddReviewer", "CanReport", "CanSetCoAuthors", "ReviewerCandidate", "CheckWithGate"}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	set := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			names := map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					names[sel.Sel.Name] = true
				}
				return true
			})
			if !slices.ContainsFunc(asks, func(a string) bool { return names[a] }) {
				continue
			}
			found++
			if names["In"] || names["actorIn"] || names["inTx"] || noRoleAsked[fn.Name.Name] != "" {
				continue
			}
			t.Errorf("%s: %s asks for a role without In", name, fn.Name.Name)
		}
	}
	if found < 10 {
		t.Errorf("only %d functions ask for a role: the search looks for the wrong names", found)
	}
}
