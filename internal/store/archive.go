package store

import (
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

var (
	errArchive = &workflow.Denied{Reason: "only a director, a lead or an admin can archive an engagement"}
	errReopen  = &workflow.Denied{Reason: "only a director or a lead can reopen an archived engagement"}
)

// Archive makes eng read only (canManageTeam) and commits its workflow
// state (StateFile). When that fails, the engagement stays open. One that is
// archived already keeps its row: its file has the same name and time.
func (s *Store) Archive(eng string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !s.canManageTeam(u, eng) {
		return errArchive
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	was, ended, err := s.archive(eng, u)
	for _, ev := range ended {
		s.Emit(ev)
	}
	if err != nil {
		return err
	}
	if !was {
		s.Emit(Event{Kind: EventEngArchived, Actor: u.Username, Token: u.Token, Eng: eng, Action: "archive"})
	}
	return nil
}

// archive is Archive under the engagement's lock; was: it was archived
// before. ended are the events of the merges it finished (endMerges), for the
// caller to send. The row comes first: workflow steps, dismissals and chat take
// no lock and look at the row only, so one made after the state was read would
// stand and be missing in the file for good. A row that is taken back leaves
// two lines in the audit log: for that moment the engagement was closed.
func (s *Store) archive(eng string, u config.User) (was bool, ended []Event, err error) {
	// a git write in progress finishes first; later ones see the archive
	// (they check it under this lock)
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.notDeleted(eng); err != nil {
		return false, nil, err
	}
	if u, err = s.inNow(u, eng); err != nil {
		return false, nil, err
	}
	if !s.canManageTeam(u, eng) {
		return false, nil, errArchive
	}
	line := db.Line{Actor: u.Username, Action: "eng.archive", Target: eng}
	// not Archived, which says no when the database fails
	if m, err := s.db.EngMeta(eng); err != nil {
		return false, nil, err
	} else if m.Archived {
		return true, nil, s.db.Audit(line.Actor, line.Action, line.Target, line.Detail)
	}
	sees := func(e string) bool { return s.CanSee(u, e) }
	ends := func(e string) bool { return workflow.AtLeast(s.In(u, e), "director") }
	if err := s.noOpenMove(eng, sees, ends); err != nil {
		return false, nil, err
	}
	if ended, err = s.endMerges(eng, ""); err != nil {
		return false, ended, err
	}
	if err := s.db.Archive(eng, u.Username, line); err != nil {
		return false, ended, err
	}
	if err := s.commitState(eng, u); err != nil {
		back := db.Line{Actor: u.Username, Action: "eng.unarchive", Target: eng, Detail: StateFileName + " not committed"}
		if uerr := s.db.Unarchive(eng, back); uerr != nil {
			s.Log().Error("the engagement is archived, but its workflow.yaml is not committed", "eng", eng, "err", uerr)
		}
		return false, ended, err
	}
	return false, ended, nil
}

// Unarchive reopens eng for changes (a director there) and takes the file of
// Archive away. Retest results still in the database go into the files, and
// leads whose finding was deleted are leads again.
func (s *Store) Unarchive(eng string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !workflow.AtLeast(s.In(u, eng), "director") {
		return errReopen
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	was, err := s.reopen(eng, u)
	if err != nil {
		return err
	}
	if was {
		// the start left it alone while it was archived (MoveResults); after
		// reopen, which holds the lock and makes a commit of its own
		if _, err := s.moveResults(eng); err != nil {
			s.Log().Error("the engagement is reopened, but its retest results are not written into its files", "eng", eng, "err", pathless(err))
		}
		// so did freeLeads
		if freed, err := s.freeLeadsOf(eng); err != nil {
			s.Log().Error("the engagement is reopened, but the leads of its deleted findings are not given back", "eng", eng, "err", pathless(err))
		} else if freed > 0 {
			s.notify(Change{Eng: eng, Kind: ChangeBoard})
		}
		s.Emit(Event{Kind: EventEngArchived, Actor: u.Username, Token: u.Token, Eng: eng, Action: "unarchive"})
	}
	return nil
}

// reopen is Unarchive under the engagement's lock; was: it was archived. The
// row comes first here too: an archived engagement takes no commit. A file
// that cannot be taken away is left to the next Archive and does not keep
// the engagement closed.
func (s *Store) reopen(eng string, u config.User) (was bool, err error) {
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.notDeleted(eng); err != nil {
		return false, err
	}
	if err := s.leadsNow(u, eng, errReopen); err != nil {
		return false, err
	}
	line := db.Line{Actor: u.Username, Action: "eng.unarchive", Target: eng}
	if m, err := s.db.EngMeta(eng); err != nil {
		return false, err
	} else if !m.Archived {
		return false, s.db.Audit(line.Actor, line.Action, line.Target, line.Detail)
	}
	if err := s.db.Unarchive(eng, line); err != nil {
		return false, err
	}
	if err := s.dropState(eng, u); err != nil {
		s.Log().Error("the engagement is reopened, but its workflow.yaml is not removed", "eng", eng, "err", err)
	}
	return true, nil
}
