package web

import (
	"errors"
	"html/template"
	"net/http"
	"strconv"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// backupKeysView is the Backup encryption panel: the stored public keys in
// their fields, when and by whom they were changed ("—" when never, or when
// the audit row is pruned), and why a save is refused.
type backupKeysView struct {
	Fields  []backupKeyField
	Count   int // the stored lines: more than the fields in a row that does not read
	Changed template.HTML
	By      string
	Error   string
	Bad     int // the refused field, which takes the focus (0: none)
}

type backupKeyField struct {
	N     int
	Value string
}

// backupKeysSave stores Admin › System's Backup encryption panel (POST
// /admin/system/backup/keys): the public keys that backups are encrypted to
// from now on (Store.SetBackupKeys, which writes the audit row). A refused
// save shows the page with the stored keys, never with what was sent: that
// may be a secret key. Empty fields turn the encryption off, so a form that
// does not read or lacks one of them is refused: it is not three empty ones.
func (s *Server) backupKeysSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(formMax); !errors.Is(err, http.ErrNotMultipart) && badForm(w, r, err) {
		return
	}
	var keys []string
	for n := range store.MaxBackupKeys {
		name := "key" + strconv.Itoa(n+1)
		if !r.PostForm.Has(name) {
			badForm(w, r, errors.New("no field "+name))
			return
		}
		keys = append(keys, r.PostForm.Get(name))
	}
	err := s.Store.SetBackupKeys(keys, auth.UserFrom(r.Context()))
	var bad *store.BackupKeyError
	if errors.As(err, &bad) {
		s.systemPageStatus(w, r, http.StatusBadRequest, systemAdmin{BackupKeys: backupKeysView{Error: bad.Error(), Bad: bad.Slot}})
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/system#backupenc", http.StatusSeeOther)
}

// backupKeysView fills the panel. A stored row that does not read is shown
// line by line, so that a save repairs it.
func (s *Server) backupKeysView(v *backupKeysView) error {
	keys, err := s.Store.BackupKeys()
	if err != nil {
		return err
	}
	v.Count = len(keys)
	for n := range store.MaxBackupKeys {
		f := backupKeyField{N: n + 1}
		if n < len(keys) {
			f.Value = keys[n]
		}
		v.Fields = append(v.Fields, f)
	}
	v.Changed, v.By = "—", "—"
	if l, _, err := s.Store.DB().AuditQuery(db.AuditFilter{Action: "setting.backup_keys", Limit: 1}); err == nil && len(l) == 1 {
		v.Changed, v.By = when(l[0].TS), l[0].Actor
	}
	return nil
}
