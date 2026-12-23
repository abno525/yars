package store

import (
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// The accounts the client gave for the test. As the contacts they are in the
// database and in no file. YARS never has their passwords, only where each is
// kept: the database, its backups and its copies are not encrypted.

// MaxTestAccounts is the most test accounts an engagement has.
const MaxTestAccounts = 100

// maxAccountText is the longest field of a test account, in characters.
const maxAccountText = 200

// accountFields are a's fields in the order of the panel.
func accountFields(a db.TestAccount) []string { return []string{a.Account, a.Role, a.Kept} }

// CleanTestAccounts trims the rows, takes hidden characters out, drops empty
// rows and checks the rest: an account is required, and no field spans lines.
func CleanTestAccounts(rows []db.TestAccount) ([]db.TestAccount, error) {
	var out []db.TestAccount
	for i, a := range rows {
		a = db.TestAccount{Account: CleanTitle(a.Account), Role: CleanTitle(a.Role), Kept: CleanTitle(a.Kept)}
		if a == (db.TestAccount{}) {
			continue
		}
		if slices.ContainsFunc(accountFields(a), func(v string) bool { return !fitsLine(v, maxAccountText) }) {
			return nil, fmt.Errorf("%w: row %d: one line, at most %d characters", ErrInvalidValue, i+1, maxAccountText)
		}
		if a.Account == "" {
			return nil, fmt.Errorf("%w: row %d: an account is required", ErrInvalidValue, i+1)
		}
		out = append(out, a)
	}
	if len(out) > MaxTestAccounts {
		return nil, fmt.Errorf("%w: at most %d rows", ErrInvalidValue, MaxTestAccounts)
	}
	return out, nil
}

// TestAccountsHash identifies a list of test accounts for optimistic
// concurrency. An empty list has one too.
func TestAccountsHash(rows []db.TestAccount) string {
	var b strings.Builder
	for _, a := range rows {
		b.WriteString(strings.Join(accountFields(a), "\x00") + "\x01")
	}
	return BodyHash(b.String())
}

// TestAccounts are eng's test accounts as u may see them: ErrNotFound for who
// may not see the engagement, ErrNoDB on a clone.
func (s *Store) TestAccounts(eng string, u config.User) ([]db.TestAccount, error) {
	if err := s.mayReadList(eng, u); err != nil {
		return nil, err
	}
	return s.db.TestAccounts(eng)
}

// UpdateTestAccounts replaces eng's test accounts as u (teamList.save). base
// must be TestAccountsHash of what u was shown.
func (s *Store) UpdateTestAccounts(eng string, rows []db.TestAccount, base string, u config.User) error {
	return teamList[db.TestAccount]{name: "test accounts", action: "eng.accounts", clean: CleanTestAccounts, hash: TestAccountsHash,
		read: (*db.Tx).TestAccounts, write: (*db.Tx).SetTestAccounts}.save(s, eng, rows, base, u)
}
