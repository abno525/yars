package store

import (
	"errors"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// WithdrawAs is what a finding is withdrawn as: one of
// workflow.WithdrawTypes and, for a duplicate, the other finding (its
// folder, ID or number; a caller that knows the folder passes it: an ID
// leads to the folder of its number, which can be another one).
type WithdrawAs struct{ Type, DuplicateOf string }

// errUnknownDup is the refusal of a duplicate of a finding that is not
// there, or does not read.
const errUnknownDup = "unknown finding to duplicate"

var errOwnDuplicate = &workflow.Denied{Reason: "a finding is not a duplicate of itself"}

func (a WithdrawAs) trim() WithdrawAs {
	return WithdrawAs{Type: strings.TrimSpace(a.Type), DuplicateOf: strings.TrimSpace(a.DuplicateOf)}
}

// Check refuses (*workflow.Denied) a type that is missing or unknown, a
// duplicate that names no finding and another type that names one. It reads
// nothing.
func (a WithdrawAs) Check() error {
	switch a = a.trim(); {
	case a.Type == "":
		return &workflow.Denied{Reason: "a type is required to withdraw a finding"}
	case !slices.Contains(workflow.WithdrawTypes, a.Type):
		return &workflow.Denied{Reason: "unknown type; valid types: " + strings.Join(workflow.WithdrawTypes, ", ")}
	case a.Type == workflow.Duplicate && a.DuplicateOf == "":
		return &workflow.Denied{Reason: "choose the finding this one duplicates"}
	case a.Type != workflow.Duplicate && a.DuplicateOf != "":
		return &workflow.Denied{Reason: "only a duplicate names another finding"}
	}
	return nil
}

// Withdraw takes a finding out of the report as u. check (nil: none) is a
// further rule of the caller, as in TransitionChecked.
func (s *Store) Withdraw(engID, dir string, as WithdrawAs, reason string, u config.User, check func(finding.Meta) error) error {
	as = as.trim()
	return s.transition(engID, dir, workflow.Withdraw, &as, reason, "", "", u, check)
}

// withdrawState makes st a finding that by took out of the report: its approval
// and its sign-offs go.
func withdrawState(st *db.State, by, reason, typ, dup string) {
	dropSignOffs(st)
	st.Status, st.ApprovedHash = workflow.Withdrawn, ""
	st.ReturnedBy, st.ReturnedReason = "", ""
	st.WithdrawnBy, st.WithdrawnReason = by, reason
	st.WithdrawnType, st.WithdrawnDup = typ, dup
}

// dropSignOffs empties the sign-offs of st; its reviewers stay.
func dropSignOffs(st *db.State) {
	for i := range st.Reviewers {
		st.Reviewers[i].ClearedHash = ""
	}
}

// duplicateOf is the ID of the finding as names ("" for another type than a
// duplicate), or why as is refused. transition answers the refusal only
// after the role and the status: who may not withdraw learns nothing about
// the other finding.
func (s *Store) duplicateOf(engID string, as WithdrawAs) (string, error) {
	if err := as.Check(); err != nil || as.Type != workflow.Duplicate {
		return "", err
	}
	if len(as.DuplicateOf) > 255 { // no file system has such a folder
		return "", &workflow.Denied{Reason: errUnknownDup}
	}
	ref, err := s.Finding(engID, as.DuplicateOf)
	var bad *UnreadableError
	if errors.Is(err, ErrNotFound) || errors.As(err, &bad) {
		return "", &workflow.Denied{Reason: errUnknownDup}
	}
	if err != nil {
		return "", err
	}
	return ref.F.Meta.ID, nil
}

// checkDuplicate refuses the finding fid as a duplicate of the finding of:
// itself (one ID, in whatever folder), and one that is withdrawn, read in
// the same transaction as the change.
func checkDuplicate(tx *db.Tx, engID, fid, of string) error {
	if of == fid {
		return errOwnDuplicate
	}
	st, err := tx.State(engID, of)
	if err != nil {
		return err
	}
	if !workflow.Active(st.Status) {
		return &workflow.Denied{Reason: of + " is withdrawn"}
	}
	return nil
}
