package store

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// MoveResults writes the retest results the database still holds (1.0 kept
// them there) into the findings' files, in every engagement that is not
// archived. The start runs it after Recover, so a move that a stop cut off is
// finished first. A stored result is the mark: what fails is tried again at
// the next start, and until then the result is read from the database. No
// event is sent and no chat row written: nobody decided anything.
func (s *Store) MoveResults() error {
	if s.db == nil {
		return ErrNoDB
	}
	ids, err := s.db.StoredResults()
	if err != nil {
		return err
	}
	for _, id := range ids {
		// the rows of an engagement that was deleted stay as they are
		if _, err := s.moveResults(id); err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrNotFound) {
			s.Log().Error("the retest results of an engagement are not written into its files", "eng", shownEng(id), "err", pathless(err))
		}
	}
	return nil
}

// moveResults is MoveResults for one engagement: nothing happens in an
// archived one. moved is the commits it made; they are named in one audit row
// (system.results, by yars); one that a stop cut off from its database write
// is named by Recover. A finding that fails is logged and holds up no other.
func (s *Store) moveResults(engID string) (moved int, err error) {
	if err := s.writable(engID); errors.Is(err, ErrArchived) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	refs, err := s.ListFindings(engID)
	if err != nil {
		return 0, err
	}
	for _, ref := range refs {
		rt := ref.F.Meta.Retest
		if rt == nil || rt.Result == "" {
			continue
		}
		fid := LogID(ref.F.Meta.ID)
		if !slices.Contains(workflow.RetestResults, rt.Result) {
			s.Log().Warn("a stored retest result is none that YARS knows; it is left in the database", "eng", engID, "finding", fid)
			continue
		}
		ok, err := s.moveResult(ref)
		if ok {
			moved++
		}
		if err != nil {
			s.Log().Error("a retest result is not written into the finding's file; it stays in the database", "eng", engID, "finding", fid, "err", pathless(err))
		}
	}
	if moved == 0 {
		return 0, nil
	}
	detail := fmt.Sprintf("%d retest results written into the files", moved)
	if moved == 1 {
		detail = "1 retest result written into the files"
	}
	s.Log().Info("retest results were written into the findings' files", "eng", engID, "count", moved)
	if err := s.db.Audit(System.Name, "system.results", engID, detail); err != nil {
		s.Log().Error("the retest results written into the files are not in the audit log", "eng", engID, "err", err)
	}
	return moved, nil
}

// moveResult moves one finding's stored result; ref is as it was listed and
// may be old: the result and the file are read again under the engagement's
// lock. A result in the file is the newer one and stays. moved: a commit was
// made. Approval, sign-offs and the latest Check follow the text, as in a
// rename (RenameNames): a reviewer reads nothing new.
func (s *Store) moveResult(ref FindingRef) (moved bool, err error) {
	engID, fid := ref.EngID, ref.F.Meta.ID
	inFile := false // the file has a result, so the stored one is only emptied
	then := func(_ FindingRef, oldHash, newHash string) error {
		return s.db.TxFor(engID, func(tx *db.Tx) error {
			if err := tx.DropIntent(engID, fid); err != nil {
				return err
			}
			return resultMovedTx(tx, engID, fid, oldHash, newHash)
		})
	}
	// never into an archived engagement
	ev, err := s.mutate(findingEdit{eng: engID, dir: ref.Dir, by: System, then: then,
		intent: func() *db.Intent { return &db.Intent{Kind: db.IntentResult} },
	}, func(f *finding.Finding) (string, error) {
		if f.Meta.ID != fid { // the folder has another finding since
			return "", errNothingToWrite
		}
		inFile = slices.Contains(workflow.RetestResults, f.Meta.RetestResult)
		rt := f.Meta.Retest
		if inFile || rt == nil || !slices.Contains(workflow.RetestResults, rt.Result) {
			return "", errNothingToWrite
		}
		return "write the retest result " + workflow.RetestLabel(rt.Result) + " into the file", f.SetMeta("retest_result", rt.Result)
	})
	if err == nil && inFile {
		unlock := s.LockEngagement(engID)
		defer unlock()
		err = s.db.TxFor(engID, func(tx *db.Tx) error {
			if err := archivedIn(tx, engID); err != nil {
				return err
			}
			return tx.ClearRetestResult(engID, fid)
		})
	}
	if errors.Is(err, ErrArchived) { // since it was listed
		err = nil
	}
	return ev.Kind != "", err
}

// resultMovedTx is moveResult's database write, which the start after a stop
// makes too (replay).
func resultMovedTx(tx *db.Tx, eng, fid, oldHash, newHash string) error {
	if err := tx.MoveHash(eng, fid, oldHash, newHash); err != nil {
		return err
	}
	return tx.ClearRetestResult(eng, fid)
}
