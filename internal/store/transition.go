package store

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// SetRetestResult writes the outcome of a retested finding into its file, as
// one commit by a.
func (s *Store) SetRetestResult(engID, dir, result string, a Actor) error {
	return s.setRetestResult(engID, dir, nil, result, a)
}

// SetRetestResultFrom is SetRetestResult for a choice made on a page that
// showed the result was ("" = none): another result stored since is
// ErrConflict.
func (s *Store) SetRetestResultFrom(engID, dir, was, result string, a Actor) error {
	return s.setRetestResult(engID, dir, func(cur string) bool { return cur == was }, result, a)
}

// RetestResultHash identifies a stored retest result ("" = none) for
// optimistic concurrency.
func RetestResultHash(result string) string { return RowHash(result) }

// SetRetestResultBase is SetRetestResult for a result chosen over the one
// read with base (RetestResultHash): another result stored since is
// ErrConflict. base "" is not checked.
func (s *Store) SetRetestResultBase(engID, dir, base, result string, a Actor) error {
	if base == "" {
		return s.setRetestResult(engID, dir, nil, result, a)
	}
	return s.setRetestResult(engID, dir, func(cur string) bool { return RetestResultHash(cur) == base }, result, a)
}

// setRetestResult writes result; read (nil: not checked) reports whether the
// result there is the one the caller read, compared under the engagement's
// lock. Without a database nothing says which findings are copies.
func (s *Store) setRetestResult(engID, dir string, read func(cur string) bool, result string, a Actor) error {
	if !slices.Contains(workflow.RetestResults, result) {
		return fmt.Errorf("%w: retest result must be %s", ErrInvalidValue, workflow.RetestResultsText())
	}
	who := a.GitAuthor()
	if u, ok := a.(config.User); ok {
		who.Name = u.Username
	}
	status := "" // as read: SetMeta builds the meta again
	var done Event
	var seq int64
	then := func(ref FindingRef, oldHash, newHash string) error {
		if s.db == nil {
			return nil
		}
		fid := ref.F.Meta.ID
		n, err := s.db.TxForSeq(engID, func(tx *db.Tx) error {
			if err := tx.DropIntent(engID, fid); err != nil {
				return err
			}
			if carryIntent(status) != nil {
				if _, err := carryApprovalTx(tx, engID, fid, oldHash, newHash); err != nil {
					return err
				}
			}
			if err := tx.ClearRetestResult(engID, fid); err != nil { // the file has it
				return err
			}
			return tx.AddMessage(engID, fid, retestMessage(result, who.Name, who.Token))
		})
		if err != nil {
			return err
		}
		seq = n
		done = findingEvent(EventRetestResult, who.Name, ref)
		done.Token, done.State = who.Token, result
		return nil
	}
	ev, err := s.mutate(findingEdit{eng: engID, dir: dir, by: a.GitAuthor(), then: then,
		intent: func() *db.Intent { return carryIntent(status) },
	}, func(f *finding.Finding) (string, error) {
		status = f.Meta.Status
		if err := s.mayEdit(a, engID, f.Meta); err != nil {
			return "", err
		}
		if s.db != nil && f.Meta.Retest == nil {
			return "", fmt.Errorf("%w: %s is not a retest finding", ErrInvalidValue, f.Meta.ID)
		}
		if f.Meta.Result() == result { // already so (a second click too)
			return "", errNothingToWrite
		}
		if read != nil && !read(f.Meta.Result()) {
			return "", ErrConflict
		}
		return "retest result " + workflow.RetestLabel(result), f.SetMeta("retest_result", result)
	})
	if done.Kind != "" {
		s.notify(Change{Eng: engID, Fid: done.Fid, Kind: ChangeChat, Seq: seq})
	}
	if ev.Kind != "" {
		s.Emit(ev)
	}
	if done.Kind != "" {
		s.Emit(done)
	}
	return err
}

// retestMessage is the chat row of a retest result that user set.
func retestMessage(result, user string, token int64) chat.Message {
	return chat.Message{ID: chat.NewID(), TS: time.Now().UTC().Truncate(time.Second), User: user, Event: "retest", Text: workflow.RetestLabel(result), Token: token}
}

// changeState loads a finding, lets fn change its state, and stores it —
// with any workflow events fn returns — in one database transaction. No git
// commit is made and no git lock is taken: the state is bound to the content
// hash read here (the ApprovalHash, handed to fn), so a concurrent edit makes
// it stale rather than wrong (clearances and approvals count only for the
// content they were given for).
func (s *Store) changeState(engID, dir string, fn func(ref FindingRef, st *db.State, hash string) ([]chat.Message, error)) error {
	return s.changeStateTx(engID, dir, func(_ *db.Tx, ref FindingRef, st *db.State, hash string) ([]chat.Message, error) {
		return fn(ref, st, hash)
	})
}

// changeStateTx is changeState for an fn that also reads another finding's
// state, in the same transaction.
func (s *Store) changeStateTx(engID, dir string, fn func(tx *db.Tx, ref FindingRef, st *db.State, hash string) ([]chat.Message, error)) error {
	if s.db == nil {
		return ErrNoDB
	}
	ref, raw, err := s.read(engID, dir, nil)
	if err != nil {
		return err
	}
	fid, hash := ref.F.Meta.ID, ApprovalHash(raw)
	// read-modify-write inside one write transaction, so another writer
	// (a request, yars export --mark) can't interleave
	seq, err := s.db.TxForSeq(engID, func(tx *db.Tx) error {
		if err := openIn(tx, engID, fid); err != nil {
			return err
		}
		st, err := tx.State(engID, fid)
		if err != nil {
			return err
		}
		applyState(&ref.F.Meta, st, ref.Full, s.Flow())
		msgs, err := fn(tx, ref, &st, hash)
		if err != nil {
			return err
		}
		if err := tx.PutState(engID, fid, st); err != nil {
			return err
		}
		for _, m := range msgs {
			if err := tx.AddMessage(engID, fid, m); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.notify(Change{Eng: engID, Fid: fid, Kind: ChangeState, Seq: seq})
	return nil
}

// Transition applies a workflow action as u: the state changes in the
// database together with a workflow event in the chat (no git commit).
// Permission and gate failures are *workflow.Denied. A withdrawal needs a
// type: Withdraw.
func (s *Store) Transition(engID, dir string, act workflow.Action, reason string, u config.User) error {
	return s.TransitionChecked(engID, dir, act, reason, u, nil)
}

// TransitionChecked is Transition with a further rule of the caller (the
// bulk bar's own limits), checked on the finding as it is inside the change.
func (s *Store) TransitionChecked(engID, dir string, act workflow.Action, reason string, u config.User, check func(finding.Meta) error) error {
	return s.transition(engID, dir, act, nil, reason, "", "", u, check)
}

// TransitionSeen is Transition for a page that showed the content with the
// full digest seen (ApprovalHash, FindingRef.Full) and the attachments with
// AttachmentsHash files: a sign-off, an approval or a Complete (SignsOff) of
// a finding changed since is refused (ErrConflict). The first 16 digits are
// not the content: a seen value that is not the whole digest is refused the
// same way. seen or files "" is not checked; another action: Transition.
func (s *Store) TransitionSeen(engID, dir string, act workflow.Action, reason, seen, files string, u config.User) error {
	if !SignsOff(act) {
		seen, files = "", ""
	}
	return s.transition(engID, dir, act, nil, reason, seen, files, u, nil)
}

// hasAction reports whether the flow has act: a status it is possible in.
func hasAction(f workflow.Flow, act workflow.Action) bool {
	from, _ := f.Target(act)
	return from != nil
}

// changedSince refuses a sign-off or an approval of a version the page did
// not show.
func changedSince() error {
	return &workflow.Denied{Reason: "the finding changed since you opened it; read it again", Err: ErrConflict}
}

// MaxReason is the most characters a reason may have: of Return, Withdraw
// and the reverts, and of a dismissal. A reason is copied into the chat,
// notifications, webhooks and mail.
const MaxReason = 4000

// reasonTooLong is the refusal's text when reason is over MaxReason
// characters, else "".
func reasonTooLong(reason string) string {
	if utf8.RuneCountInString(reason) <= MaxReason {
		return ""
	}
	return fmt.Sprintf("the reason is longer than %d characters", MaxReason)
}

// hold is one thing that holds an action back, in the words its refusal has
// for it. of is the check result whose message the words are; nil: they are
// YARS's own (the check gate's).
type hold struct {
	text string
	of   *rules.Violation
}

// deniedBy is the refusal of act by held (at least one), each text once: a rule
// may find a quote twice. It is worded a second time with the messages of the
// results apart (workflow.Denied): a message is the text of a rule, a script or
// the AI model, and can repeat what the finding says.
func deniedBy(act workflow.Action, held []hold) *workflow.Denied {
	var all, own, theirs, by []string
	results := map[[3]string]bool{}
	for _, h := range held {
		if h.of != nil {
			results[[3]string{h.of.Rule, h.of.Target, h.of.Quote}] = true
			if h.of.Rule != "" && !slices.Contains(by, h.of.Rule) {
				by = append(by, h.of.Rule)
			}
		}
		switch {
		case slices.Contains(all, h.text):
			continue
		case h.of == nil:
			own = append(own, h.text)
		default:
			theirs = append(theirs, h.text)
		}
		all = append(all, h.text)
	}
	cannot := "cannot " + strings.ToLower(workflow.Label(act)) + ": "
	d := &workflow.Denied{Reason: cannot + strings.Join(all, "; ")}
	if len(theirs) > 0 {
		what := "1 open check result"
		if n := len(results); n > 1 {
			what = fmt.Sprintf("%d open check results", n)
		}
		if len(by) > 0 { // a rule file that cannot be read has no rule to name
			what += " (" + strings.Join(by, ", ") + ")"
		}
		own = append(own, what)
		d.Own, d.Theirs = cannot+strings.Join(own, "; "), strings.Join(theirs, "\n")
	}
	return d
}

// transition applies act. as is what a Withdraw is; nil names no type, and a
// Withdraw without one is refused (Withdraw is the way to it).
func (s *Store) transition(engID, dir string, act workflow.Action, as *WithdrawAs, reason, seen, files string, u config.User, check func(finding.Meta) error) error {
	if check == nil {
		check = func(finding.Meta) error { return nil }
	}
	if !workflow.NeedsReason(act) {
		reason = "" // only Return, Withdraw and the reverts carry one
	}
	reason = strings.TrimSpace(reason)
	if msg := reasonTooLong(reason); msg != "" {
		// first: before the rules run and before anything is read
		return &workflow.Denied{Reason: msg}
	}
	if s.db == nil {
		return ErrNoDB
	}
	if err := s.writable(engID); err != nil {
		return err
	}
	u = s.In(u, engID)
	if f := s.Flow(); !hasAction(f, act) {
		// an action the workflow does not have (complete in the standard
		// one, a review step in the simple one) is refused as such before
		// the content the page showed is compared: no stale page sends the
		// caller to read it again for an action never taken here. Check
		// refuses it without reading the finding.
		return f.Check(u, finding.Meta{}, act)
	}
	// Style rules can be slow (Approve and Complete without the check gate
	// run scripts and AI rules; Submit runs the fast rules only), so they run
	// outside the lock on a snapshot; the change is refused if the finding
	// changed meanwhile.
	linted := ""
	aiOpen := false // an AI rule could not run and held nothing (blocking)
	if (workflow.Gated(act) || SignsOff(act)) && s.Linter != nil {
		ref, raw, err := s.read(engID, dir, nil)
		if err != nil {
			return err
		}
		full := ApprovalHash(raw)
		if seen != "" && full != seen {
			// first, as in the change: no gate or rule for content not seen
			return changedSince()
		}
		if err := workflow.CheckWithGate(u, ref.F.Meta, act, s.Config()); err != nil {
			return err
		}
		if err := check(ref.F.Meta); err != nil {
			return err
		}
		var held []hold
		if held, aiOpen, err = s.blocking(act, ref, full, u, rules.All); err != nil {
			return err
		}
		if len(held) > 0 {
			return deniedBy(act, held)
		}
		linted = full
	}
	var typ, dup string
	var asErr error // answered in its place, at the Withdraw case
	if act == workflow.Withdraw {
		if as == nil {
			as = &WithdrawAs{}
		}
		typ = as.Type
		dup, asErr = s.duplicateOf(engID, *as)
	}
	var done Event
	fid := ""
	err := s.changeStateTx(engID, dir, func(tx *db.Tx, ref FindingRef, st *db.State, hash string) ([]chat.Message, error) {
		fid = ref.F.Meta.ID
		u, err := s.teamTx(tx, u, engID) // the role can be gone since the rules ran
		if err != nil {
			return nil, err
		}
		done = userEvent(EventStatus, u, ref)
		done.Action, done.From, done.Reason = string(act), ref.F.Meta.Status, strings.TrimSpace(reason)
		changed := seen != "" && hash != seen
		if files != "" && !changed {
			// read inside the transaction: a file written before it is seen
			// here; one written after clears a sign-off given here
			// (takeSignOffs, in verification)
			now, err := s.AttachmentsHash(engID, ref.Dir)
			if err != nil {
				return nil, err
			}
			changed = now != files
		}
		if changed {
			return nil, changedSince()
		}
		if linted != "" && hash != linted {
			return nil, &workflow.Denied{Reason: "the finding changed while its checks ran; try again", Err: ErrConflict}
		}
		if linted != "" && SignsOff(act) {
			// a run started since the read above: the content it covers now
			if g, err := s.checkGate(engID, ref.F.Meta.ID, hash); err != nil {
				return nil, err
			} else if g != "" {
				return nil, &workflow.Denied{Reason: "cannot " + strings.ToLower(workflow.Label(act)) + ": " + g}
			}
		}
		if err := workflow.CheckWithGate(u, ref.F.Meta, act, s.Config()); err != nil {
			return nil, err
		}
		if err := check(ref.F.Meta); err != nil {
			return nil, err
		}
		uncleared := func() {
			for i := range st.Reviewers {
				st.Reviewers[i].ClearedHash = ""
			}
		}
		ev := chat.Message{ID: chat.NewID(), TS: time.Now().UTC().Truncate(time.Second), User: u.Username, Event: string(act), Token: u.Token}
		switch act {
		case workflow.Submit:
			uncleared()
			st.ReturnedBy, st.ReturnedReason = "", ""
		case workflow.Return:
			r := strings.TrimSpace(reason)
			if r == "" {
				return nil, &workflow.Denied{Reason: "a reason is required to return a finding"}
			}
			uncleared()
			st.ReturnedBy, st.ReturnedReason, ev.Text = u.Username, r, r
		case workflow.Withdraw:
			r := strings.TrimSpace(reason)
			if r == "" {
				return nil, &workflow.Denied{Reason: "a reason is required to withdraw a finding"}
			}
			if asErr != nil {
				return nil, asErr
			}
			if dup != "" {
				if err := checkDuplicate(tx, engID, fid, dup); err != nil {
					return nil, err
				}
			}
			uncleared()
			st.ApprovedHash = ""
			st.ReturnedBy, st.ReturnedReason = "", ""
			st.WithdrawnBy, st.WithdrawnReason, ev.Text = u.Username, r, r
			st.WithdrawnType, st.WithdrawnDup = typ, dup
			done.WithdrawType, done.DuplicateOf = typ, dup
		case workflow.Revise:
			uncleared()
			st.WithdrawnBy, st.WithdrawnReason = "", ""
			st.WithdrawnType, st.WithdrawnDup = "", ""
			st.ReturnedBy, st.ReturnedReason = "", ""
		case workflow.Clear:
			// the clearance is for exactly this content; a director reviewing
			// unassigned joins the reviewers
			i := slices.IndexFunc(st.Reviewers, func(r db.Reviewer) bool { return r.Name == u.Username })
			if i < 0 {
				st.Reviewers = append(st.Reviewers, db.Reviewer{Name: u.Username})
				i = len(st.Reviewers) - 1
			}
			// SignedHash stays when a step back empties the sign-off (SignedOff)
			st.Reviewers[i].ClearedHash, st.Reviewers[i].SignedHash = hash, hash
		case workflow.Reopen:
			r := strings.TrimSpace(reason)
			if r == "" {
				return nil, &workflow.Denied{Reason: "a reason is required to revert a finding"}
			}
			uncleared()
			st.ApprovedHash = ""
			ev.Text = r
		case workflow.Unreport:
			// back to complete: the approval, the sign-offs and the remote
			// pages of earlier exports stay
			r := strings.TrimSpace(reason)
			if r == "" {
				return nil, &workflow.Denied{Reason: "a reason is required to revert a finding"}
			}
			ev.Text = r
		case workflow.TakeBack:
			uncleared() // the author changes it again: sign-offs start over
			st.ReturnedBy, st.ReturnedReason = "", ""
		case workflow.Approve:
			st.ApprovedHash = hash // approval is for exactly this content
		case workflow.Complete:
			// the simple workflow's approval: for exactly this content, so
			// an edit through YARS keeps it complete (carryApproval)
			uncleared()
			st.ReturnedBy, st.ReturnedReason = "", ""
			st.ApprovedHash = hash
		}
		_, st.Status = s.Flow().Target(act)
		return []chat.Message{ev}, nil
	})
	if err != nil {
		return err
	}
	if aiOpen {
		// AI rules fail open: the step went through although one could not
		// run. Written here, once per step taken, never where the gate is
		// read (every page view reads it). No rule and no message: the
		// "ai call failed" lines and the finding's Checks strip have them.
		s.Log().Warn("checks: an AI rule could not run; the gate stayed open", "eng", engID, "finding", LogID(fid), "user", u.Username, "action", string(act))
	}
	_, done.To = s.Flow().Target(act)
	s.Emit(done)
	return nil
}

// MarkExported marks a complete finding reported because u sent it to a
// destination that marks what it gets (mark_reported). Only the finding's
// author or a director sends it, so only they mark it, as with Mark
// reported (workflow.CanReport, checked on the finding as it is inside the
// change); the event's text names the destination. Another sender, or a
// finding not complete: *workflow.Denied. sent and files are what was sent, as
// TransitionSeen has them: the content's full digest (FindingRef.Full) and the
// attachments' AttachmentsHash. A finding changed since stays complete, as its
// new text is not at the destination (*workflow.Denied wrapping ErrConflict);
// "" is not checked.
func (s *Store) MarkExported(engID, dir, destination, sent, files string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if err := s.writable(engID); err != nil {
		return err
	}
	var done Event
	err := s.changeStateTx(engID, dir, func(tx *db.Tx, ref FindingRef, st *db.State, hash string) ([]chat.Message, error) {
		u, err := s.teamTx(tx, u, engID)
		if err != nil {
			return nil, err
		}
		if !workflow.CanReport(u, ref.F.Meta) {
			return nil, &workflow.Denied{Reason: "only the author, a director or a lead can mark a finding reported"}
		}
		from, to := s.Flow().Target(workflow.Report)
		if !slices.Contains(from, ref.F.Meta.Status) {
			return nil, &workflow.Denied{Reason: ref.F.Meta.ID + " is " + ref.F.Meta.Status + ", not complete"}
		}
		changed := sent != "" && hash != sent
		if files != "" && !changed {
			now, err := s.AttachmentsHash(engID, ref.Dir)
			if err != nil {
				return nil, err
			}
			changed = now != files
		}
		if changed {
			return nil, &workflow.Denied{Reason: "the finding changed while it was sent", Err: ErrConflict}
		}
		done = userEvent(EventStatus, u, ref)
		done.Action, done.From, done.To, done.Destination = string(workflow.Report), ref.F.Meta.Status, to, destination
		st.Status = to
		return []chat.Message{{ID: chat.NewID(), TS: time.Now().UTC().Truncate(time.Second), User: u.Username,
			Event: string(workflow.Report), Text: destination, Token: u.Token}}, nil
	})
	if err == nil {
		s.Emit(done)
	}
	return err
}

// SetReviewers replaces the reviewer list as u. A new name that cannot review
// the finding (cannotReview) refuses the list, wrapping ErrInvalidValue; one
// that is on it stays, whatever its account may do now. The author and the
// co-authors are never assigned: a director author's own sign-off is kept as
// it is, and dropped with the next list once a return or a take back cleared
// it. Clearances of reviewers who stay are kept. The simple workflow has no
// reviewers: refused (*workflow.Denied).
func (s *Store) SetReviewers(engID, dir string, names []string, u config.User) error {
	return s.SetReviewersFrom(engID, dir, "", names, u)
}

// ReviewersHash is the base of a finding's reviewer list: a hash of the
// names, in order. Sign-offs are not part of it: a sign-off of someone who
// stays on the list is kept whatever the list is replaced with.
func ReviewersHash(m finding.Meta) string {
	return BodyHash(strings.Join(slices.Sorted(slices.Values(m.Reviewers)), "\x00"))
}

// SetReviewersFrom is SetReviewers for a list chosen on a page that showed
// the reviewers with base (ReviewersHash): when the list changed since, the
// names given would drop whoever was added meanwhile, with their sign-off,
// so it is refused (*workflow.Denied wrapping ErrConflict). base "" is not
// checked.
func (s *Store) SetReviewersFrom(engID, dir, base string, names []string, u config.User) error {
	if err := s.noReviewers(); err != nil {
		return err
	}
	var done Event
	err := s.changeStateTx(engID, dir, func(tx *db.Tx, ref FindingRef, st *db.State, _ string) ([]chat.Message, error) {
		m := ref.F.Meta
		u, err := s.teamTx(tx, u, engID)
		if err != nil {
			return nil, err
		}
		if !workflow.CanAddReviewers(u, m) {
			return nil, reviewersDenied(m)
		}
		// after the permission: who may not change the list learns nothing
		// about it from a base
		if base != "" && base != ReviewersHash(m) {
			return nil, &workflow.Denied{Reason: "the reviewers changed since you opened the page; choose again", Err: ErrConflict}
		}
		done = userEvent(EventReviewers, u, ref)
		done.State = m.Status
		isOld := func(n string) bool {
			return slices.ContainsFunc(st.Reviewers, func(r db.Reviewer) bool { return r.Name == n })
		}
		var list []string
		for _, n := range names {
			if n = strings.TrimSpace(n); n == "" || slices.Contains(list, n) {
				continue
			}
			if !isOld(n) {
				if why, err := s.cannotReview(tx, engID, m, n); err != nil {
					return nil, err
				} else if why != "" {
					return nil, &workflow.Denied{Reason: why, Err: ErrInvalidValue}
				}
			}
			if !m.IsAuthor(n) {
				list = append(list, n)
			}
		}
		if !workflow.CanAssign(u, m) {
			// a reviewer only adds: nobody assigned (or signed off) is dropped
			for _, old := range st.Reviewers {
				if !m.IsAuthor(old.Name) && !slices.Contains(list, old.Name) {
					return nil, &workflow.Denied{Reason: "only the author, a director or a lead can remove a reviewer"}
				}
			}
			for _, n := range list {
				if !isOld(n) && !workflow.CanAddReviewer(u, m, n) {
					return nil, &workflow.Denied{Reason: errSelfAssign}
				}
			}
		}
		if len(list) == 0 && m.Status == "verification" {
			// nobody could sign it off: it would wait for ever
			return nil, &workflow.Denied{Reason: "a finding in verification keeps at least one reviewer"}
		}
		for _, r := range st.Reviewers {
			// an author's own sign-off stays; a co-author's only while it counts:
			// they can have been a reviewer before they were a co-author
			if r.Name == m.Author && r.ClearedHash != "" || r.Name != m.Author && m.IsAuthor(r.Name) && slices.Contains(m.ClearedBy, r.Name) {
				list = append(list, r.Name)
			}
		}
		sort.Strings(list)
		var next []db.Reviewer
		done.Reviewers, done.Added, done.Removed = list, nil, nil
		for _, old := range st.Reviewers {
			// an author's own entry (a director's sign-off) is no assignment
			if !m.IsAuthor(old.Name) && !slices.Contains(list, old.Name) {
				done.Removed = append(done.Removed, old.Name)
			}
		}
		for _, n := range list {
			r := db.Reviewer{Name: n}
			added := true
			for _, old := range st.Reviewers {
				if old.Name == n {
					r.ClearedHash, r.SignedHash, added = old.ClearedHash, old.SignedHash, false
				}
			}
			if added {
				done.Added = append(done.Added, n)
			}
			next = append(next, r)
		}
		st.Reviewers = next
		return nil, nil
	})
	if err == nil && len(done.Added)+len(done.Removed) > 0 {
		s.Emit(done)
	}
	return err
}

const errSelfAssign = "only the author, a director or a lead can make you a reviewer"

// cannotReview is why n cannot be a new reviewer of m in eng, "" when they
// can: an author, or not an enabled account that sees the engagement with the
// role for it there. It asks inside the write, so an account that was disabled
// or taken off the team meanwhile is not assigned.
func (s *Store) cannotReview(tx *db.Tx, eng string, m finding.Meta, n string) (string, error) {
	if m.IsAuthor(n) {
		return n + " wrote this finding", nil
	}
	x, ok, err := tx.User(n)
	if err != nil {
		return "", err
	}
	if ok = ok && !x.Disabled; ok {
		if ok, err = seesIn(tx, x, eng); err != nil {
			return "", err
		}
	}
	if ok {
		if x, err = s.inTx(tx, x, eng); err != nil {
			return "", err
		}
		ok = workflow.ReviewerCandidate(x, m)
	}
	if !ok {
		return n + " is not a reviewer, director or lead on this engagement's team", nil
	}
	return "", nil
}

// newReviewers refuses the first of names that cannot review m, a finding of
// eng that is about to be made, with SetReviewersFrom's words.
func (s *Store) newReviewers(eng string, m finding.Meta, names []string) error {
	if err := s.noReviewers(); err != nil {
		return err
	}
	if s.db == nil {
		return ErrNoDB
	}
	return s.db.Tx(func(tx *db.Tx) error {
		for _, n := range names {
			if why, err := s.cannotReview(tx, eng, m, n); err != nil {
				return err
			} else if why != "" {
				return &workflow.Denied{Reason: why, Err: ErrInvalidValue}
			}
		}
		return nil
	})
}

// noReviewers refuses a change of the reviewer list in a workflow without
// reviewers (the simple one).
func (s *Store) noReviewers() error {
	if !s.Flow().HasReviewers() {
		return &workflow.Denied{Reason: "the simple workflow has no reviewers"}
	}
	return nil
}

// reviewersDenied is why the reviewer list of m cannot change: the finding
// is no longer open, or the user may not assign.
func reviewersDenied(m finding.Meta) error {
	if m.Status != "draft" && m.Status != "verification" {
		return &workflow.Denied{Reason: "reviewers can only change in draft or verification (finding is " + m.Status + ")"}
	}
	return &workflow.Denied{Reason: "only a reviewer, the author, a director or a lead can assign reviewers"}
}

// AddReviewers adds names to the reviewer list as u, merged with the list as
// it is inside the change, so a reviewer someone added meanwhile (and their
// sign-off) stays. A name that cannot review the finding (cannotReview), and
// u's own when u may only add (workflow.CanAddReviewer), are skipped; when no
// name could be added and none was on the list already, it is
// *workflow.Denied, wrapping ErrInvalidValue when the names are at fault. In
// the simple workflow, which has no reviewers, it is refused too.
func (s *Store) AddReviewers(engID, dir string, names []string, u config.User) error {
	if err := s.noReviewers(); err != nil {
		return err
	}
	var done Event
	err := s.changeStateTx(engID, dir, func(tx *db.Tx, ref FindingRef, st *db.State, _ string) ([]chat.Message, error) {
		m := ref.F.Meta
		u, err := s.teamTx(tx, u, engID)
		if err != nil {
			return nil, err
		}
		if !workflow.CanAddReviewers(u, m) {
			return nil, reviewersDenied(m)
		}
		done = userEvent(EventReviewers, u, ref)
		done.State = m.Status
		var refused []string
		var fault error // ErrInvalidValue once a name is at fault
		kept := false
		for _, n := range names {
			if n = strings.TrimSpace(n); n == "" {
				continue
			}
			if slices.ContainsFunc(st.Reviewers, func(r db.Reviewer) bool { return r.Name == n }) {
				kept = true
				continue
			}
			why, err := s.cannotReview(tx, engID, m, n)
			if err != nil {
				return nil, err
			}
			switch {
			case why != "":
				refused, fault = append(refused, why), ErrInvalidValue
			case !workflow.CanAddReviewer(u, m, n):
				refused = append(refused, errSelfAssign)
			default:
				st.Reviewers = append(st.Reviewers, db.Reviewer{Name: n})
				done.Added = append(done.Added, n)
			}
		}
		if len(done.Added) == 0 && !kept {
			if len(refused) == 0 {
				refused = []string{"no reviewer given"}
			}
			return nil, &workflow.Denied{Reason: strings.Join(refused, "; "), Err: fault}
		}
		sort.Slice(st.Reviewers, func(i, j int) bool { return st.Reviewers[i].Name < st.Reviewers[j].Name })
		done.Reviewers = nil
		for _, r := range st.Reviewers {
			done.Reviewers = append(done.Reviewers, r.Name)
		}
		return nil, nil
	})
	if err == nil && len(done.Added) > 0 {
		s.Emit(done)
	}
	return err
}
