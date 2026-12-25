package store

import (
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// ContactList is the client's people of an engagement. They are personal data:
// they are in the database and in no file, so no push, clone, report or export
// has them. An email address or a phone number is any text: YARS sends nothing
// there.
var ContactList = TeamList[db.Contact]{
	Max:    50,
	Fields: func(c db.Contact) []string { return []string{c.Name, c.Role, c.Email, c.Phone, c.Hours} },
	Row: func(f []string) db.Contact {
		return db.Contact{Name: f[0], Role: f[1], Email: f[2], Phone: f[3], Hours: f[4]}
	},
	need: "a name", name: "contacts", action: "eng.contacts",
	read: (*db.Tx).Contacts, write: (*db.Tx).SetContacts,
}

// Contacts are eng's contacts as u may see them: ErrNotFound for who may not
// see the engagement, ErrNoDB on a clone.
func (s *Store) Contacts(eng string, u config.User) ([]db.Contact, error) {
	if err := s.mayReadList(eng, u); err != nil {
		return nil, err
	}
	return s.db.Contacts(eng)
}

// UpdateContacts replaces eng's contacts as u (TeamList.save). base must be
// the hash of what u was shown.
func (s *Store) UpdateContacts(eng string, rows []db.Contact, base string, u config.User) error {
	return ContactList.save(s, eng, rows, base, u)
}
