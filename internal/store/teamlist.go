package store

import (
	"errors"
	"fmt"
	"slices"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// teamList is a list that an engagement's team keeps in the database and in no
// file: the client's contacts, the test accounts.
type teamList[T comparable] struct {
	name   string // in the audit line
	action string // of the audit line
	clean  func([]T) ([]T, error)
	hash   func([]T) string
	read   func(*db.Tx, string) ([]T, error)
	write  func(*db.Tx, string, []T) error
}

// mayReadList refuses u a team list of eng: ErrNotFound for who may not see the
// engagement, ErrNoDB on a clone.
func (s *Store) mayReadList(eng string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	if ok, err := s.Sees(u, eng); err != nil || !ok {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// errSameList ends the transaction of a save that changes nothing.
var errSameList = errors.New("the list is the same")

// save replaces eng's list as u, who is on its team or sees every engagement,
// not on an archived one. base must be the hash of what u was shown, else
// ErrConflict. The team and the archive are asked in the write's own
// transaction: who is taken off meanwhile writes nothing. The audit line has
// counts only. Rows that are there already are no write.
func (l teamList[T]) save(s *Store, eng string, rows []T, base string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	rows, err := l.clean(rows)
	if err != nil {
		return err
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	err = s.db.TxFor(eng, func(tx *db.Tx) error {
		if !SeesAll(u) {
			if team, err := tx.Members(eng); err != nil || !slices.Contains(team, u.Username) {
				return cmpErr(err, ErrNotFound)
			}
		}
		if err := archivedIn(tx, eng); err != nil {
			return err
		}
		cur, err := l.read(tx, eng)
		if err != nil {
			return err
		}
		if l.hash(cur) != base {
			return ErrConflict
		}
		if slices.Equal(rows, cur) {
			return errSameList
		}
		if err := l.write(tx, eng, rows); err != nil {
			return err
		}
		return tx.Audit(u.Username, l.action, eng, fmt.Sprintf("%s %d → %d", l.name, len(cur), len(rows)))
	})
	if errors.Is(err, errSameList) {
		return nil
	}
	return err
}
