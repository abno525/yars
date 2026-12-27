package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// findingActs are the tools for one action on a finding.
var findingActs = []tool{
	{name: "add_reviewer", action: "reviewers", desc: "Add one reviewer to a finding in draft or verification and keep the others: unlike set_field reviewers it needs neither the current list nor a base. The author, a reviewer, a director or a lead adds one; a reviewer who is neither a director nor a lead cannot add themselves. The answer has reviewers, the list as it is then. A name that is on the list already changes nothing.",
		required: []param{pEng, pFinding, {"reviewer", "one username: a reviewer or a director on the engagement's team, not an author of the finding"}},
		simple: &toolText{desc: "Not part of the simple workflow: every call is refused (not_allowed).",
			params: map[string]string{"reviewer": "a username"}},
		run: addReviewer},
	{name: "merge_finding", action: "status", also: "edit", destructive: true, desc: mergeWhat + " An author who reviews the target stays its reviewer. Only a director or a lead of the engagement merges." + confirmNote,
		required: []param{pEng, {"finding", "the finding merged away: its ID (F-002) or directory name"}, {"into", "the finding it goes into: its ID (F-001) or directory name"}},
		simple:   &toolText{desc: mergeWhat + confirmNote},
		run:      mergeFinding},
	{name: "hand_over", action: "edit", destructive: true, desc: handOverWhat + " The new author is an enabled account on the engagement's team and no reviewer of the finding; the reviewers stay, their sign-offs are void. The author, a director or a lead of the engagement hands over, in draft or verification.",
		required: []param{pEng, pFinding, {"to", "username of the new author"}},
		optional: []param{{"from", "the author as you read it: refused with conflict when it is another one now"}},
		boolArgs: []param{{"stay", "the old author stays as a co-author"}},
		simple:   &toolText{desc: handOverWhat + " The new author is an enabled account. Only a draft is handed over."},
		run:      handOver},
	{name: "move_finding", action: "status", also: "edit", destructive: true, desc: moveWhat + " The authors who are not on the other engagement's team are named and the move is refused, unless add_team is true. A draft or a finding in verification moves; reviewers and sign-offs stay behind. Only a director or a lead of both engagements moves one, and a token must be valid for both." + confirmNote,
		required: []param{pEng, pFinding, {"to", "the ID of the engagement it goes to"}},
		boolArgs: []param{{"add_team", "put its authors on the other engagement's team when they are not"}},
		simple: &toolText{desc: moveWhat + " Only a draft moves, and a token must be valid for both engagements." + confirmNote,
			params: map[string]string{"add_team": "no use in the simple workflow: every account sees every engagement"}},
		run: moveFinding},
	{name: "reopen_thread", action: "comment", desc: "Open a resolved chat thread again without a message. A reply with add_chat_message opens it too. A thread that is not resolved is refused.",
		required: []param{pEng, pFinding, {"thread", "thread ID"}},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			if err := a.need("thread"); err != nil {
				return "", err
			}
			if _, err := s.Store.PostChat(ref.EngID, ref.Dir, chat.Message{Reopens: a.str("thread")}, u); err != nil {
				return "", err
			}
			return okMsg("reopened")
		}},
	{name: "dismiss_check", action: "checks", also: "edit", desc: dismissWhat + " A warning is dismissed by who may edit the finding, an error by a reviewer, a director or a lead, and not on their own finding." + dismissPlace,
		required: []param{pEng, pFinding, pRule, {"reason", "why the result does not count; it is posted in the result's chat thread"}},
		optional: []param{pTarget, pQuote, pMessage},
		simple:   &toolText{desc: dismissWhat + " A warning and an error are dismissed by who may edit the finding." + dismissPlace},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			if err := a.need("rule", "reason"); err != nil {
				return "", err
			}
			if err := s.Store.DismissNamed(ref.EngID, ref.Dir, a.result(), a.str("reason"), u); err != nil {
				return "", s.placesRefused(err)
			}
			return okMsg("dismissed")
		}},
	{name: "restore_check", action: "checks", also: "edit", desc: restoreWhat + " Who may dismiss the result may restore it." + dismissPlace,
		required: []param{pEng, pFinding, pRule},
		optional: []param{pTarget, pQuote, pMessage},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			if err := a.need("rule"); err != nil {
				return "", err
			}
			if err := s.Store.RestoreNamed(ref.EngID, ref.Dir, a.result(), u); err != nil {
				return "", s.placesRefused(err)
			}
			return okMsg("the result counts") // restored now, or never dismissed
		}},
	{name: "cancel_check", action: "checks", desc: "Stop the check that runs or waits on a finding, or its AI fix. A cancelled check leaves no result and no chat thread, and the check before it is the latest again. A cancelled fix keeps the fixes it made; only who may edit the finding cancels one, and a token needs edit for it. With neither running it is refused.",
		required: []param{pEng, pFinding},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			// a fix writes: a token that may not edit does not decide on one
			if tk, ok := tokenFrom(ctx); ok && !tk.Allows("edit") && s.Store.FixRunning(ref.EngID, ref.F.Meta.ID) {
				return "", &workflow.Denied{Reason: "this token may not " + actionLabel["edit"]}
			}
			if err := s.Store.CancelRun(ref.EngID, ref.Dir, u); err != nil {
				return "", err
			}
			return okMsg("cancelled")
		}},
}

// How dismiss_check and restore_check name a result: as get_check_results
// and lint_finding give it.
var (
	pRule    = param{"rule", "the result's rule"}
	pTarget  = param{"target", "the result's target, exactly as given, also when it is under untrusted, e.g. section:Impact; without it the rule's one place with that quote (or with no quote) is taken, and several places are refused"}
	pQuote   = param{"quote", "the result's quote, exactly as given; leave it out only when the result has none"}
	pMessage = param{"message", "the result's message, exactly as given: only for a result without a quote, and only needed when the rule has several of those in the place"}
)

// result is the result the four name.
func (a args) result() store.Named {
	return store.Named{Rule: a.str("rule"), Target: a.str("target"), Quote: a.str("quote"), Message: a.str("message")}
}

// What the two do, as both workflows word it.
const (
	dismissWhat  = "Dismiss one result of the finding's checks, a false positive for example: it no longer holds the finding back, the reason is posted in its chat thread and the thread is resolved. A result that is dismissed already is refused."
	restoreWhat  = "Make a dismissed check result count again. A result that is not dismissed stays as it is; one that does not exist is refused."
	dismissPlace = " Name the result by rule, target and quote, as get_check_results gives them, and one without a quote by its message too."
)

// placesRefused words the refusal of a result that is in several places and was
// named without one: the places the server has a name for are in the message,
// the others under "untrusted", a line each. Any other error is as it was.
func (s *Server) placesRefused(err error) error {
	var e *store.PlacesError
	if !errors.As(err, &e) {
		return err
	}
	var own, theirs []string
	for _, p := range e.Places {
		if mine, other := s.targetOf(p); other != "" {
			theirs = append(theirs, other)
		} else {
			own = append(own, mine)
		}
	}
	if len(theirs) > 0 {
		own = append(own, "the places untrusted.detail names")
	}
	return refusal{"invalid", e.Text(own), strings.Join(theirs, "\n")}
}

// mergeWhat is what merge_finding does, as both workflows word it.
const mergeWhat = "Merge a finding into another one of the engagement, a duplicate for example. Each section of the finding is added to the same section of the target under the heading Merged from <ID>, its assets, its CWE, OWASP and CVE IDs and its attachments (evidence too) are added to the target's, its authors become co-authors of the target, and the finding is withdrawn with the reason \"merged into <ID>\". The target keeps its title, its severity with the reason for it, its CVSS and its details. It is refused while a section of the finding has a placeholder of its template, such as {{host}}."

// handOverWhat is what hand_over does, as both workflows word it.
const handOverWhat = "Give a finding to somebody else to write: they become its author and are told. The old author is named in found_by."

// namesRefused answers invalid when the store refused a list of accounts for
// the names in it, whoever sends them; any other error is as it was.
func namesRefused(err error) error {
	var d *workflow.Denied
	if errors.Is(err, store.ErrInvalidValue) && errors.As(err, &d) {
		return invalid("%s", d.Reason)
	}
	return err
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
	if err := s.Store.AddReviewers(ref.EngID, ref.Dir, names, u); err != nil {
		return "", namesRefused(err)
	}
	// the list as it is now: someone else may have added a name too
	if ref, err = s.Store.Finding(ref.EngID, ref.Dir); err != nil {
		return "", err
	}
	return ok(struct {
		Reviewers []string `json:"reviewers"`
	}{append([]string{}, ref.F.Meta.Reviewers...)})
}

func handOver(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if err := a.need("to"); err != nil {
		return "", err
	}
	to := strings.TrimSpace(a.str("to"))
	stay, _ := a["stay"].(bool)
	if err := s.Store.HandOver(ref.EngID, ref.Dir, to, strings.TrimSpace(a.str("from")), stay, u); err != nil {
		return "", err
	}
	return okMsg("handed " + ref.F.Meta.ID + " over to " + to)
}

func mergeFinding(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	src, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if err := a.need("into"); err != nil {
		return "", err
	}
	dst, err := s.resolve(src.EngID, a.str("into"))
	if errors.Is(err, store.ErrNotFound) {
		return "", refuse("not_found", fmt.Sprintf("unknown finding %q", a.str("into"))) // which of the two
	}
	if err != nil {
		return "", err
	}
	if err := s.Store.Merge(src.EngID, src.Dir, dst.Dir, u); err != nil {
		var sec *store.SectionError
		if errors.As(err, &sec) && !s.ownSection(sec.Name) { // a heading written by hand
			return "", refusal{"invalid", store.ErrInvalidBody.Error() + ": " + sec.Err.Error(), sec.Name}
		}
		return "", err
	}
	from := src.F.Meta.ID
	return okMsg("merged " + from + " into " + dst.F.Meta.ID + "; " + from + " is withdrawn")
}
