package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// The client's people of an engagement. They are personal data: they are in
// the database and in no file, so no push, clone, report or export has them.

// MaxContacts is the most contacts an engagement has.
const MaxContacts = 50

// maxContactText is the longest field of a contact, in characters.
const maxContactText = 200

// contactFields are c's fields in the order of the panel.
func contactFields(c db.Contact) []string {
	return []string{c.Name, c.Role, c.Email, c.Phone, c.Hours}
}

// CleanContacts trims the rows, takes hidden characters out, drops empty rows
// and checks the rest: a name is required, and no field spans lines. An email
// address or a phone number is any text: YARS sends nothing there.
func CleanContacts(rows []db.Contact) ([]db.Contact, error) {
	var out []db.Contact
	for i, c := range rows {
		c = db.Contact{Name: CleanTitle(c.Name), Role: CleanTitle(c.Role), Email: CleanTitle(c.Email), Phone: CleanTitle(c.Phone), Hours: CleanTitle(c.Hours)}
		if c == (db.Contact{}) {
			continue
		}
		if slices.ContainsFunc(contactFields(c), func(v string) bool { return !fitsLine(v, maxContactText) }) {
			return nil, fmt.Errorf("%w: row %d: one line, at most %d characters", ErrInvalidValue, i+1, maxContactText)
		}
		if c.Name == "" {
			return nil, fmt.Errorf("%w: row %d: a name is required", ErrInvalidValue, i+1)
		}
		out = append(out, c)
	}
	if len(out) > MaxContacts {
		return nil, fmt.Errorf("%w: at most %d rows", ErrInvalidValue, MaxContacts)
	}
	return out, nil
}

// ContactsHash identifies a list of contacts for optimistic concurrency. An
// empty list has one too.
func ContactsHash(rows []db.Contact) string {
	var b strings.Builder
	for _, c := range rows {
		b.WriteString(strings.Join(contactFields(c), "\x00") + "\x01")
	}
	return BodyHash(b.String())
}

// Contacts are eng's contacts as u may see them: ErrNotFound for who may not
// see the engagement, ErrNoDB on a clone.
func (s *Store) Contacts(eng string, u config.User) ([]db.Contact, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	if _, err := s.Engagement(eng); err != nil {
		return nil, err
	}
	if ok, err := s.Sees(u, eng); err != nil || !ok {
		return nil, cmpErr(err, ErrNotFound)
	}
	return s.db.Contacts(eng)
}

// errSameContacts ends the transaction of a save that changes nothing.
var errSameContacts = errors.New("the contacts are the same")

// UpdateContacts replaces eng's contacts as u, who is on its team or sees every
// engagement, not on an archived one. base must be ContactsHash of what u was
// shown, else ErrConflict. The team and the archive are asked in the write's
// own transaction: who is taken off meanwhile writes nothing. The audit line
// has counts only. Contacts that are there already are no write.
func (s *Store) UpdateContacts(eng string, rows []db.Contact, base string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	rows, err := CleanContacts(rows)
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
		cur, err := tx.Contacts(eng)
		if err != nil {
			return err
		}
		if ContactsHash(cur) != base {
			return ErrConflict
		}
		if slices.Equal(rows, cur) {
			return errSameContacts
		}
		if err := tx.SetContacts(eng, rows); err != nil {
			return err
		}
		return tx.Audit(u.Username, "eng.contacts", eng, fmt.Sprintf("contacts %d → %d", len(cur), len(rows)))
	})
	if errors.Is(err, errSameContacts) {
		return nil
	}
	return err
}
