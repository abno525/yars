package mcp

import (
	"context"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// findingActs are the tools for one action on a finding.
var findingActs = []tool{
	{name: "add_reviewer", action: "reviewers", serverOnly: true, desc: "Add one reviewer to a finding in draft or verification and keep the others: unlike set_field reviewers it needs neither the current list nor a base. The author, a reviewer or a director adds one; a reviewer who is not a director cannot add themselves. The answer has reviewers, the list as it is then. A name that is on the list already changes nothing.",
		required: []param{pEng, pFinding, {"reviewer", "one username: a reviewer or a director on the engagement's team, not the finding's author"}},
		simple: &toolText{desc: "Not part of the simple workflow: every call is refused (not_allowed).",
			params: map[string]string{"reviewer": "a username"}},
		run: addReviewer},
}

// mayReview refuses a name that is not a reviewer or director account on
// the engagement's team, or is the author (a director author already on the
// list stays). In the simple workflow, which has no reviewers, it checks
// nothing: the store refuses any list (not_allowed), so no name is judged as
// if it could be one.
func (s *Server) mayReview(ref store.FindingRef, names []string) error {
	if s.Users == nil || !s.flow().HasReviewers() {
		return nil
	}
	users := s.Users()
	for _, n := range names {
		if m := ref.F.Meta; n == m.Author && slices.Contains(m.Reviewers, n) {
			continue // a director author's own sign-off: kept as it is (Q25)
		}
		ok := false
		if i := slices.IndexFunc(users, func(x config.User) bool { return x.Username == n }); i >= 0 {
			var err error
			if ok, err = s.Store.MayReview(users[i], ref.EngID, ref.F.Meta); err != nil {
				return err // the team read failed: not the name's fault
			}
		}
		if !ok {
			return invalid("%s is not a reviewer or director account on the engagement's team (or is the author)", n)
		}
	}
	return nil
}

func addReviewer(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if err := a.need("reviewer"); err != nil {
		return "", err
	}
	names := []string{strings.TrimSpace(a.str("reviewer"))}
	if err := s.mayReview(ref, names); err != nil {
		return "", err
	}
	if err := s.Store.AddReviewers(ref.EngID, ref.Dir, names, u); err != nil {
		return "", err
	}
	// the list as it is now: someone else may have added a name too
	if ref, err = s.Store.Finding(ref.EngID, ref.Dir); err != nil {
		return "", err
	}
	return ok(struct {
		Reviewers []string `json:"reviewers"`
	}{append([]string{}, ref.F.Meta.Reviewers...)})
}
