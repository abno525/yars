package store

import (
	"fmt"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/seal"
	"github.com/abno525/yars/internal/workflow"
)

// MaxBackupKeys is how many public keys backups can be encrypted to.
const MaxBackupKeys = 3

// BackupKeyError is a key that cannot be saved. It does not hold what was
// given: that may be a secret key.
type BackupKeyError struct {
	Slot int // the field, from 1
	Why  string
}

func (e *BackupKeyError) Error() string { return fmt.Sprintf("Recipient %d: %s", e.Slot, e.Why) }

// BackupKeys are the public keys backups are encrypted to, as they are
// stored: none, and backups are plain. A stored line that is no key is given
// too, so that an admin sees it; backup.Recipients refuses it.
func (s *Store) BackupKeys() ([]string, error) {
	if s.db == nil {
		return nil, nil
	}
	v, err := s.db.Setting(db.BackupKeysKey)
	if err != nil || v == "" {
		return nil, err
	}
	return strings.Split(v, "\n"), nil
}

// SetBackupKeys stores the public keys backups are encrypted to from now on,
// as actor (admins only), audited when they change. Empty ones are left out;
// none at all makes backups plain. A key that cannot be used is a
// *BackupKeyError, and nothing is stored.
func (s *Store) SetBackupKeys(keys []string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change the backup keys"}
	}
	var stored, short []string
	field := map[string]int{} // where each key stands
	for i, k := range keys {
		if strings.TrimSpace(k) == "" {
			continue
		}
		if len(stored) == MaxBackupKeys {
			return &BackupKeyError{i + 1, fmt.Sprintf("more than %d keys", MaxBackupKeys)}
		}
		r, err := seal.ParseRecipient(k)
		if err != nil {
			return &BackupKeyError{i + 1, err.Error()}
		}
		if at := field[r.String()]; at > 0 {
			return &BackupKeyError{i + 1, fmt.Sprintf("the same as recipient %d", at)}
		}
		field[r.String()] = i + 1
		stored, short = append(stored, r.String()), append(short, r.Short())
	}
	was, err := s.db.Setting(db.BackupKeysKey)
	v := strings.Join(stored, "\n")
	if err != nil || was == v {
		return err
	}
	if err := s.db.SetSetting(db.BackupKeysKey, v); err != nil {
		return err
	}
	detail := "none"
	if len(short) > 0 {
		detail = strings.Join(short, " · ")
	}
	return s.db.Audit(actor.Username, "setting.backup_keys", "", detail)
}
