package store

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// CanDismiss reports whether u may dismiss (or restore) a violation of the
// given level on a finding: warnings need edit rights, errors also the
// reviewer role or more, and in the standard workflow another person than
// one of the finding's authors (dismissRefusal).
func (s *Store) CanDismiss(u config.User, eng string, m finding.Meta, level string) bool {
	return s.dismissRefusal(u, eng, m, level) == ""
}

// dismissRefusal is why u may not dismiss (or restore) a violation of the
// given level on the finding of eng ("" when u may). An error on one's own finding
// is another person's to dismiss, whatever the author's role, a director's
// too; the simple workflow, where a team can be one person, keeps it the
// author's.
func (s *Store) dismissRefusal(u config.User, eng string, m finding.Meta, level string) string {
	return s.mayNotDismiss(s.In(u, eng), m, level)
}

// mayNotDismiss is dismissRefusal of u with the role it has on the team.
func (s *Store) mayNotDismiss(u config.User, m finding.Meta, level string) string {
	switch {
	case !workflow.CanEdit(u, m) && level != "error":
		return "only someone who may edit the finding can dismiss a warning"
	case !workflow.CanEdit(u, m), level == "error" && !workflow.AtLeast(u, "reviewer"):
		return "only a reviewer, a director or a lead can dismiss an error"
	case level == "error" && !s.Flow().Simple && m.IsAuthor(u.Username):
		return "an error on your own finding is dismissed by another reviewer, a director or a lead"
	}
	return ""
}

// mayDismissTx asks dismissRefusal again in the transaction that dismisses or
// restores: the check of the finding before it can have waited.
func (s *Store) mayDismissTx(tx *db.Tx, u config.User, eng string, m finding.Meta, level string) error {
	now, err := s.teamTx(tx, u, eng)
	if err != nil {
		return err
	}
	if why := s.mayNotDismiss(now, m, level); why != "" {
		return &workflow.Denied{Reason: why}
	}
	return nil
}

// Named names a result of a finding's checks as the lists give it. Target may
// be left out while the rule has the quote in one place. Message tells results
// without a quote apart: it may be left out while the rule has one in the place.
type Named struct{ Rule, Target, Quote, Message string }

// says reports whether r is not another result than n by its message: it has a
// quote, or is the only one its rule can have in its place, or says what n does
// (a form can post its line breaks as CRLF).
func (n Named) says(r db.CheckResult) bool {
	lf := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
	return n.Message == "" || r.Quote != "" || storedViolation(r).One || lf(r.Message) == lf(n.Message)
}

// DismissWhy is DismissNamed for a result that its rule, place and quote name.
func (s *Store) DismissWhy(engID, dir, rule, target, quote, reason string, u config.User) error {
	return s.DismissNamed(engID, dir, Named{Rule: rule, Target: target, Quote: quote}, reason, u)
}

// DismissNamed marks the finding's violation n (resultNamed) as not
// counting: the submit/approve gate ignores it and check runs post no
// comment for it; its open comment is resolved. Warnings need edit rights,
// errors also the reviewer role (CanDismiss). The reason is required: it is
// kept with the dismissal and posted as u's reply in the violation's open
// thread before it is resolved. It covers that one result row: the same
// quote in another place still counts. A violation that is dismissed is not
// dismissed again: who did it and why stay (one with more matches than its
// dismissal covers is open, and is).
func (s *Store) DismissNamed(engID, dir string, n Named, reason string, u config.User) error {
	reason = strings.TrimSpace(reason)
	if reason == "" { // asked here, not only by the page
		return fmt.Errorf("%w: Reason is required", ErrInvalidValue)
	}
	if msg := reasonTooLong(reason); msg != "" {
		return fmt.Errorf("%w: %s", ErrInvalidValue, msg)
	}
	if s.db == nil {
		return ErrNoDB
	}
	if err := s.onTeam(u, engID); err != nil {
		return err
	}
	if err := s.writable(engID); err != nil {
		return err
	}
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return err
	}
	r, err := s.resultNamed(ref, n)
	if err != nil {
		return err
	}
	if r.Level == "" {
		return s.noViolation(ref, n)
	}
	if why := s.dismissRefusal(u, engID, ref.F.Meta, r.Level); why != "" {
		return &workflow.Denied{Reason: why}
	}
	fid := ref.F.Meta.ID
	k := db.DismissKey(r.Rule, r.QuoteHash)
	// the resolve markers written: each is told as Resolve on the page is
	var resolved []Event
	seq, err := s.db.TxForSeq(engID, func(tx *db.Tx) error {
		resolved = nil
		if err := s.mayDismissTx(tx, u, engID, ref.F.Meta, r.Level); err != nil {
			return err
		}
		if err := openIn(tx, engID, fid); err != nil {
			return err
		}
		ds, err := tx.Dismissals(engID, fid)
		if err != nil {
			return err
		}
		if _, ok := db.Covering(ds, r); ok {
			return fmt.Errorf("%w: that violation of %s is dismissed already", ErrInvalidValue, r.Rule)
		}
		if err := tx.Dismiss(db.Dismissal{Eng: engID, Fid: fid, Rule: r.Rule, QuoteHash: r.QuoteHash, Level: r.Level, By: u.Username, Reason: reason, Covers: r.Matches}); err != nil {
			return err
		}
		of, err := threadResults(tx, engID, fid)
		if err != nil {
			return err
		}
		mine := map[string]bool{} // the violation's threads (one per section)
		for th, result := range of {
			if result == k {
				mine[th] = true
			}
		}
		if len(mine) == 0 {
			return nil
		}
		msgs, err := tx.Messages(engID, fid)
		if err != nil {
			return err
		}
		for _, it := range chat.Timeline(msgs) {
			if it.Thread != nil && mine[it.Thread.Root.ID] && !it.Thread.Resolved {
				if reason != "" {
					if err := tx.AddMessage(engID, fid, chat.Message{ID: chat.NewID(), TS: time.Now().UTC().Truncate(time.Second),
						User: u.Username, Reply: it.Thread.Root.ID, Text: reason, Token: u.Token}); err != nil {
						return err
					}
				}
				marker := chat.Message{ID: chat.NewID(), TS: time.Now().UTC().Truncate(time.Second), User: u.Username, Resolves: it.Thread.Root.ID, Token: u.Token}
				if err := tx.AddMessage(engID, fid, marker); err != nil {
					return err
				}
				ev := userEvent(EventResolved, u, ref)
				ev.Action, ev.MsgID, ev.Reply, ev.Section = "resolve", marker.ID, it.Thread.Root.ID, it.Thread.Root.Section
				resolved = append(resolved, ev)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(u.Username, "check.dismiss", engID+"/"+fid, dismissDetail(r.Rule, r.Level, r.Target)+" · "+reason)
	s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeState, Seq: seq})
	s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeCheck})
	if len(resolved) > 0 { // the section panels' counts and the chat list follow
		s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeChat, Seq: seq})
	}
	for _, ev := range resolved {
		s.Emit(ev)
	}
	return nil
}

// endOwnDismissals ends the dismissals of errors on eng/fid by whoever is an
// author in after, the finding's file as it is written next, and was not in
// before: an error on one's own finding is another person's to dismiss
// (dismissRefusal), also when it became one's own later. It goes before the
// commit, as takeSignOffs does: a stop between the two leaves an error open,
// never one's own dismissal standing. The ones it ended are for
// putBackDismissals.
func (s *Store) endOwnDismissals(eng, fid string, before, after []byte) ([]db.Dismissal, error) {
	if s.db == nil || s.Flow().Simple || after == nil {
		return nil, nil
	}
	now, err := finding.Parse(after)
	if err != nil {
		return nil, nil // not a finding any more: it has no authors
	}
	var had finding.Meta
	if old, err := finding.Parse(before); err == nil {
		had = old.Meta
	}
	fresh := slices.DeleteFunc(now.Meta.Authors(), had.IsAuthor)
	if len(fresh) == 0 {
		return nil, nil
	}
	var ended []db.Dismissal
	err = s.db.TxFor(eng, func(tx *db.Tx) error {
		ended = nil
		ds, err := tx.Dismissals(eng, fid)
		if err != nil {
			return err
		}
		for _, k := range slices.Sorted(maps.Keys(ds)) {
			d := ds[k]
			if d.Level == "warning" || !slices.Contains(fresh, d.By) {
				continue
			}
			if err := tx.Undismiss(eng, fid, d.Rule, d.QuoteHash); err != nil {
				return err
			}
			ended = append(ended, d)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ended, nil
}

// putBackDismissals gives back what endOwnDismissals ended, after the commit it
// was ended for failed; a row dismissed again since keeps that dismissal.
func (s *Store) putBackDismissals(eng, fid string, ended []db.Dismissal) {
	if len(ended) == 0 {
		return
	}
	if err := s.db.TxFor(eng, func(tx *db.Tx) error {
		ds, err := tx.Dismissals(eng, fid)
		if err != nil {
			return err
		}
		for _, d := range ended {
			if _, again := ds[db.DismissKey(d.Rule, d.QuoteHash)]; again {
				continue
			}
			d.Eng, d.Fid = eng, fid
			if err := tx.Dismiss(d); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		s.Log().Error("the dismissals ended for a commit that failed are not put back", "eng", eng, "finding", LogID(fid), "err", err)
	}
}

// PlacesError refuses a violation named without its place when the rule finds
// the quote in several (resultNamed). A place can have a heading somebody wrote by
// hand in it, or be what a script calls it.
type PlacesError struct {
	Rule, Quote string
	Places      []string
}

func (e *PlacesError) Error() string {
	return ErrInvalidValue.Error() + ": " + e.Text(e.Places)
}

func (e *PlacesError) Unwrap() error { return ErrInvalidValue }

// Text is the refusal with places for the places.
func (e *PlacesError) Text(places []string) string {
	what := "that quote"
	if e.Quote == "" {
		what = "a violation without a quote"
	}
	return e.Rule + " finds " + what + " in " + strings.Join(places, ", ") + "; name the place"
}

// noViolation refuses a dismissal or a restore of a violation that is not
// there. When the finding changed since its last check the refusal says so:
// that check's results, which MCP lists as stale, are not of this text.
func (s *Store) noViolation(ref FindingRef, n Named) error {
	what := "with that quote"
	switch {
	case n.Quote != "":
	case n.Message != "":
		what = "with that message"
	default:
		what = "without a quote"
	}
	run, ok, err := s.db.LatestRun(ref.EngID, ref.F.Meta.ID)
	if err != nil {
		return err
	}
	if ok && !db.SameContent(run.ContentHash, ref.Full) {
		return fmt.Errorf("%w: no violation %s %s; the finding changed since its last check, run Check again", ErrInvalidValue, n.Rule, what)
	}
	return fmt.Errorf("%w: no violation %s %s", ErrInvalidValue, n.Rule, what)
}

// RuleRenamed moves the dismissals of rule from to rule to in every
// engagement, archived ones too, and with them the results and steps of the
// stored check runs: a rule renamed on Admin › Rules is the same rule, and
// what was dismissed for it stays dismissed, also before the next check
// (the stored results are what the gate and the Checks strip read, and what
// a result's chat thread is found by). It is called once the rename is
// committed. The audit log gets one row with both IDs and the count of
// dismissals; the commit's own row names the new ID only.
func (s *Store) RuleRenamed(from, to, actor string) error {
	if s.db == nil || from == to {
		return nil
	}
	n, err := s.db.RenameRule(from, to)
	if err != nil {
		return err
	}
	moved := fmt.Sprintf("%d dismissals moved", n)
	if n == 1 {
		moved = "1 dismissal moved"
	}
	s.audit(actor, "rules.rename", to, from+" → "+to+" · "+moved)
	s.Invalidate("") // stored results moved too, counted or not
	return nil
}

// dismissDetail names a result row in the audit log: its rule, level and
// place. The quote stays out: it is finding text (for a secrets rule the
// secret itself), and the audit log is kept longer and read more widely
// than the finding.
func dismissDetail(rule, level, target string) string {
	if target == "" {
		target = "finding"
	}
	return rule + " · " + level + " · " + target
}

// dismissedBy is what the audit log keeps of a dismissal whose row is gone:
// who had made it and why.
func dismissedBy(d db.Dismissal) string {
	was := "dismissed by " + d.By
	if d.Reason != "" {
		was += ": " + d.Reason
	}
	return was
}

// Undismiss is RestoreNamed for a result that its rule, place and quote name.
func (s *Store) Undismiss(engID, dir, rule, target, quote string, u config.User) error {
	return s.RestoreNamed(engID, dir, Named{Rule: rule, Target: target, Quote: quote}, u)
}

// RestoreNamed makes the dismissed violation n (resultNamed) count again;
// the same people who may dismiss it may do this. It asks for no reason;
// like a dismissal it leaves a row in the audit log. One that counts already
// stays as it is; one that is not there is refused.
func (s *Store) RestoreNamed(engID, dir string, n Named, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if err := s.onTeam(u, engID); err != nil {
		return err
	}
	if err := s.writable(engID); err != nil {
		return err
	}
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return err
	}
	r, err := s.resultNamed(ref, n)
	if err != nil {
		return err
	}
	fid := ref.F.Meta.ID
	ds, err := s.db.Dismissals(engID, fid)
	if err != nil {
		return err
	}
	// its own dismissal, or an earlier one (db.EarlierHash: that one covers
	// more than this row, and restoring the row ends it)
	d, ok := db.Lookup(ds, r)
	if !ok {
		if r.Level == "" {
			return s.noViolation(ref, n)
		}
		return nil
	}
	if why := s.dismissRefusal(u, engID, ref.F.Meta, d.Level); why != "" {
		return &workflow.Denied{Reason: why}
	}
	seq, err := s.db.TxForSeq(engID, func(tx *db.Tx) error {
		if err := s.mayDismissTx(tx, u, engID, ref.F.Meta, d.Level); err != nil {
			return err
		}
		if err := openIn(tx, engID, fid); err != nil {
			return err
		}
		if err := tx.Undismiss(engID, fid, r.Rule, db.EarlierHash(r)); err != nil {
			return err
		}
		return tx.Undismiss(engID, fid, r.Rule, r.QuoteHash)
	})
	if err != nil {
		return err
	}
	s.audit(u.Username, "check.restore", engID+"/"+fid, dismissDetail(r.Rule, d.Level, r.Target)+" · "+dismissedBy(d))
	s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeState, Seq: seq})
	s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeCheck})
	return nil
}
