package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// TeamList is a list that an engagement's team keeps in the database and in no
// file: the client's contacts, the test accounts. A row is a few fields of one
// line, the first of them required.
type TeamList[T comparable] struct {
	Max    int              // the most rows
	Fields func(T) []string // in the order of the panel
	Row    func([]string) T // Fields the other way round

	need   string // the required field, in a refusal
	name   string // in the audit line
	action string // of the audit line
	read   func(*db.Tx, string) ([]T, error)
	write  func(*db.Tx, string, []T) error
}

// maxListText is the longest field of a row, in characters.
const maxListText = 200

// Clean trims the rows, takes hidden characters out, drops empty rows and
// checks the rest.
func (l TeamList[T]) Clean(rows []T) ([]T, error) {
	var out []T
	var empty T
	for i, row := range rows {
		f := l.Fields(row)
		for k := range f {
			f[k] = CleanTitle(f[k])
		}
		if row = l.Row(f); row == empty {
			continue
		}
		if slices.ContainsFunc(f, func(v string) bool { return !fitsLine(v, maxListText) }) {
			return nil, fmt.Errorf("%w: row %d: one line, at most %d characters", ErrInvalidValue, i+1, maxListText)
		}
		if f[0] == "" {
			return nil, fmt.Errorf("%w: row %d: %s is required", ErrInvalidValue, i+1, l.need)
		}
		out = append(out, row)
	}
	if len(out) > l.Max {
		return nil, fmt.Errorf("%w: at most %d rows", ErrInvalidValue, l.Max)
	}
	return out, nil
}

// Hash identifies a list for optimistic concurrency. An empty one has a hash
// too.
func (l TeamList[T]) Hash(rows []T) string {
	var b strings.Builder
	for _, row := range rows {
		b.WriteString(strings.Join(l.Fields(row), "\x00") + "\x01")
	}
	return BodyHash(b.String())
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
func (l TeamList[T]) save(s *Store, eng string, rows []T, base string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	rows, err := l.Clean(rows)
	if err != nil {
		return err
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	err = s.db.TxFor(eng, func(tx *db.Tx) error {
		if ok, err := seesIn(tx, u, eng); err != nil || !ok {
			return cmpErr(err, ErrNotFound)
		}
		if err := archivedIn(tx, eng); err != nil {
			return err
		}
		cur, err := l.read(tx, eng)
		if err != nil {
			return err
		}
		if l.Hash(cur) != base {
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
