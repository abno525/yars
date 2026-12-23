package store

import (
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
	if err := s.mayReadList(eng, u); err != nil {
		return nil, err
	}
	return s.db.Contacts(eng)
}

// UpdateContacts replaces eng's contacts as u (teamList.save). base must be
// ContactsHash of what u was shown.
func (s *Store) UpdateContacts(eng string, rows []db.Contact, base string, u config.User) error {
	return teamList[db.Contact]{name: "contacts", action: "eng.contacts", clean: CleanContacts, hash: ContactsHash,
		read: (*db.Tx).Contacts, write: (*db.Tx).SetContacts}.save(s, eng, rows, base, u)
}
