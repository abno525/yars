package backup

import (
	"errors"
	"fmt"
	"strings"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/seal"
)

// ErrKeysSetting: the stored public keys do not read. Such a server makes no
// backup, rather than a plain one.
var ErrKeysSetting = errors.New("the backup keys do not read; save them again on Admin › System")

// Recipients are the public keys that backups of the server are encrypted to
// (store.SetBackupKeys). None, when the setting is missing: backups are
// plain. A setting that is there and does not read, a blank line included, is
// ErrKeysSetting.
func Recipients(d *db.DB) ([]seal.Recipient, error) {
	v, err := d.Setting(db.BackupKeysKey)
	if err != nil || v == "" {
		return nil, err
	}
	var to []seal.Recipient
	for i, l := range strings.Split(v, "\n") {
		r, err := seal.ParseRecipient(l)
		if err != nil {
			return nil, fmt.Errorf("%w (key %d: %w)", ErrKeysSetting, i+1, err)
		}
		to = append(to, r)
	}
	return to, nil
}
