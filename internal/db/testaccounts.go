package db

// TestAccount is an account the client gave for the test. Kept is where its
// password is: the name of an entry in the team's password manager, never the
// password.
type TestAccount struct{ Account, Role, Kept string }

// TestAccounts lists eng's test accounts in their order.
func (d *DB) TestAccounts(eng string) ([]TestAccount, error) { return testAccounts(d, eng) }

// TestAccounts is TestAccounts inside a transaction.
func (tx *Tx) TestAccounts(eng string) ([]TestAccount, error) { return testAccounts(tx, eng) }

func testAccounts(q querier, eng string) ([]TestAccount, error) {
	return list(q, func(r scanner) (a TestAccount, err error) {
		err = r.Scan(&a.Account, &a.Role, &a.Kept)
		return a, err
	}, "SELECT account, role, kept FROM engagement_accounts WHERE eng = ? ORDER BY pos", eng)
}

// SetTestAccounts replaces eng's test accounts.
func (tx *Tx) SetTestAccounts(eng string, as []TestAccount) error {
	tx.touch(eng)
	if _, err := tx.Exec("DELETE FROM engagement_accounts WHERE eng = ?", eng); err != nil {
		return err
	}
	for i, a := range as {
		if _, err := tx.Exec("INSERT INTO engagement_accounts(eng, pos, account, role, kept) VALUES (?, ?, ?, ?, ?)",
			eng, i, a.Account, a.Role, a.Kept); err != nil {
			return err
		}
	}
	return nil
}
