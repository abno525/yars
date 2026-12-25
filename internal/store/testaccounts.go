package store

import (
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// TestAccountList is the accounts the client gave for the test. As the contacts
// they are in the database and in no file. YARS never has their passwords, only
// where each is kept: the database, its backups and its copies are not
// encrypted.
var TestAccountList = TeamList[db.TestAccount]{
	Max:    100,
	Fields: func(a db.TestAccount) []string { return []string{a.Account, a.Role, a.Kept} },
	Row:    func(f []string) db.TestAccount { return db.TestAccount{Account: f[0], Role: f[1], Kept: f[2]} },
	need:   "an account", name: "test accounts", action: "eng.accounts",
	read: (*db.Tx).TestAccounts, write: (*db.Tx).SetTestAccounts,
}

// TestAccounts are eng's test accounts as u may see them: ErrNotFound for who
// may not see the engagement, ErrNoDB on a clone.
func (s *Store) TestAccounts(eng string, u config.User) ([]db.TestAccount, error) {
	if err := s.mayReadList(eng, u); err != nil {
		return nil, err
	}
	return s.db.TestAccounts(eng)
}

// UpdateTestAccounts replaces eng's test accounts as u (TeamList.save). base
// must be the hash of what u was shown.
func (s *Store) UpdateTestAccounts(eng string, rows []db.TestAccount, base string, u config.User) error {
	return TestAccountList.save(s, eng, rows, base, u)
}
