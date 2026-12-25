package store

import (
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// setSettings stores server settings, key and value, with their one line in the
// audit log, all or none: a page never says "failed" of a change that stands,
// and none stands that the log does not have. The caller has asked whether
// actor may change them.
func (s *Store) setSettings(actor config.User, action, detail string, rows ...[2]string) error {
	return s.db.Tx(func(tx *db.Tx) error {
		for _, r := range rows {
			if err := tx.SetSetting(r[0], r[1]); err != nil {
				return err
			}
		}
		return tx.Audit(actor.Username, action, "", detail)
	})
}
