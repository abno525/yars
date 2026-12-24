package web

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/backup"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/seal"
)

// restoreMax caps an uploaded backup.
const restoreMax = 16 << 30

// restoreResult is a restore's report, carried to the page after the
// redirect (shown once).
type restoreResult struct {
	Target                    string
	Schema, Engagements, Find int // Schema is the backup's
	Now                       int // the schema the restore migrated it to
	HasKey                    bool
	PointInTime               bool // every repository is at the commit of the database's moment
	TwoFactor                 int  // accounts with two-factor login
	Deliveries                int  // waiting webhook deliveries the restore gave up
}

// The file fields of the Restore panel.
const (
	restoreKeyField = "backupkey"
	restoreField    = "backup"
)

// restoreUpload restores an uploaded backup (POST /admin/system/restore,
// multipart field "backup"; admin only) into a new folder beside the data
// folder; the running server keeps serving its own (D24). The upload is
// streamed to a temporary file as it was sent, so an encrypted one stays
// encrypted there; the file is removed afterwards, and a refused backup
// leaves nothing on disk. The field "backupkey" is the key file of an
// encrypted backup, before or after it. It is kept in memory only: that is
// why the form is read part by part (ParseMultipartForm writes files).
func (s *Server) restoreUpload(w http.ResponseWriter, r *http.Request) {
	clearDeadlines(w) // a large upload outlasts the server's read timeout
	r.Body = http.MaxBytesReader(w, r.Body, restoreMax)
	start, by := time.Now(), auth.UserFrom(r.Context()).Username
	fail := func(status int, field, msg string) {
		s.systemPageStatus(w, r, status, systemAdmin{RestoreError: msg, RestoreBad: field})
	}
	// refused is fail for a form that arrived whole
	refused := func(field, msg string) {
		// why is on the page: the reason names files of the upload
		s.log().Warn("restore: an uploaded backup is refused", "user", by, "ms", time.Since(start).Milliseconds())
		fail(http.StatusBadRequest, field, msg)
	}
	data := s.Store.Repo().Dir
	// faulty answers a failure of the server's own (restoreFault), and is
	// false for any other
	faulty := func(err error) bool {
		msg, reason := restoreFault(err)
		if reason == nil {
			return false
		}
		folder := filepath.Dir(data)
		if tmp := os.TempDir(); strings.Contains(err.Error(), filepath.Join(tmp, "yars-restore-")) {
			folder = tmp // the copy of a plain backup's database
		}
		s.log().Error("restore: an uploaded backup is not restored", "user", by, "folder", folder, "err", reason, "ms", time.Since(start).Milliseconds())
		fail(http.StatusInternalServerError, restoreField, msg)
		return true
	}
	// cut is fail for a form that did not arrive, or was not written
	cut := func(field string, err error) {
		if faulty(err) {
			return
		}
		status := http.StatusBadRequest
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			status = http.StatusRequestEntityTooLarge
		}
		fail(status, field, err.Error())
	}
	mr, err := r.MultipartReader()
	if err != nil {
		fail(http.StatusBadRequest, restoreField, "choose a backup file")
		return
	}
	tmp, upload := "", "the upload"
	var keys []seal.Identity
	keySeen := false
	// what is wrong with the form's files, and the field it is about. It is
	// answered once the whole form is read: a browser that is still sending
	// shows a broken connection, not the page
	bad, badField := "", ""
	for {
		part, err := mr.NextPart() // leaves out what is unread of the part before
		if err == io.EOF {         // not errors.Is: a form cut short wraps it
			break
		}
		if err != nil {
			cut(restoreField, err)
			return
		}
		if bad != "" {
			continue
		}
		switch part.FormName() {
		case restoreKeyField:
			if keySeen {
				bad, badField = "more than one key file", restoreKeyField
				continue
			}
			keySeen = true
			if keys, err = uploadedKeys(part); errors.Is(err, errNotBackupKey) {
				bad, badField = err.Error(), restoreKeyField
			} else if err != nil {
				cut(restoreKeyField, err)
				return
			}
		case restoreField:
			if tmp != "" {
				bad, badField = "more than one backup file", restoreField
				continue
			}
			if n := filepath.Base(part.FileName()); n != "." && n != "/" && n != "" {
				upload = n
			}
			f, err := os.CreateTemp(filepath.Dir(data), ".yars-restore-*.zip")
			if err != nil { // the restored folder could not go there either
				fail(http.StatusInternalServerError, restoreField, "cannot write beside "+data+": "+err.Error())
				return
			}
			tmp = f.Name()
			defer os.Remove(tmp)
			_, err = io.Copy(f, part)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				cut(restoreField, err)
				return
			}
		}
	}
	if bad != "" {
		refused(badField, bad)
		return
	}
	if tmp == "" {
		fail(http.StatusBadRequest, restoreField, "choose a backup file")
		return
	}
	// one restore at a time: two in the same second would share the target,
	// and the one refused would remove the other's folder
	s.restoreMu.Lock()
	start = time.Now()
	target := data + ".restored-" + time.Now().Format("20060102-150405")
	rep, err := backup.RestoreSealed(tmp, target, keys)
	s.restoreMu.Unlock()
	if err != nil {
		if faulty(err) {
			return
		}
		// the reason names the file the admin chose, not its temporary copy
		field, msg := restoreField, strings.ReplaceAll(err.Error(), tmp, upload)
		switch {
		case errors.Is(err, zip.ErrFormat):
			msg = "not a ZIP file"
		case errors.Is(err, backup.ErrEncrypted):
			field, msg = restoreKeyField, "the backup is encrypted: choose its key"
		case errors.Is(err, backup.ErrNoKey): // or its header is damaged
			field, msg = restoreKeyField, "wrong key, or the backup is damaged"
		case errors.Is(err, seal.ErrDamaged):
			msg = "the backup is cut short or changed"
		}
		refused(field, msg)
		return
	}
	s.Store.DB().Audit(by, "restore.upload", target, "")
	s.log().Info("restore: an uploaded backup is restored into a new folder", "user", by, "engagements", rep.Engagements, "findings", rep.Findings,
		"point_in_time", rep.PointInTime, "ms", time.Since(start).Milliseconds())
	if js, err := json.Marshal(restoreResult{Target: target, Schema: rep.Schema, Now: db.SchemaVersion, Engagements: rep.Engagements, Find: rep.Findings,
		HasKey: rep.HasKey, PointInTime: rep.PointInTime, TwoFactor: rep.TwoFactor, Deliveries: rep.Deliveries}); err == nil {
		s.flash.put(r, "restore", string(js))
	}
	http.Redirect(w, r, "/admin/system#restore", http.StatusSeeOther)
}

// restoreFault tells whether a restore failed for the server and not for the
// backup: the panel's text and the reason for the log, "" and nil when not. Any
// other failed write is the backup's, such as a name that is a file and a
// folder. The reason is the bare one: a path in err can be a name of the
// backup.
func restoreFault(err error) (string, error) {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || db.DiskFull(err) {
		return "not enough free space on the server", syscall.ENOSPC
	}
	for _, e := range []error{fs.ErrPermission, syscall.EROFS, syscall.EIO, syscall.EMFILE, syscall.ENFILE} {
		if errors.Is(err, e) {
			return "server error: " + e.Error(), e
		}
	}
	return "", nil
}

// errNotBackupKey:the file chosen as Backup key holds none, or is too large
// for one.
var errNotBackupKey = errors.New("not a backup key")

// uploadedKeys reads the key file of the Restore form. A form sent without
// one has the part too, with no name and nothing in it: no keys. Any other
// error than errNotBackupKey is one of the connection.
func uploadedKeys(part *multipart.Part) ([]seal.Identity, error) {
	keys, err := seal.ParseIdentities(part)
	switch {
	case errors.Is(err, seal.ErrNoSecret) && part.FileName() == "":
		return nil, nil
	case errors.Is(err, seal.ErrNoSecret), errors.Is(err, seal.ErrNotSecret), errors.Is(err, seal.ErrKeyFileSize):
		return nil, errNotBackupKey
	}
	return keys, err
}

// restoreView fills the Restore panel: a restore just made (once) and the
// last one (from the audit log).
func (s *Server) restoreView(r *http.Request, v *systemAdmin) {
	v.LastRestore, v.RestoreBy, v.RestoreDir = "—", "—", "—"
	if l, _, err := s.Store.DB().AuditQuery(db.AuditFilter{Action: "restore.upload", Limit: 1}); err == nil && len(l) == 1 {
		v.LastRestore, v.RestoreBy, v.RestoreDir = when(l[0].TS), l[0].Actor, l[0].Target
	}
	if js := s.flash.take(r, "restore"); js != "" {
		var res restoreResult
		if json.Unmarshal([]byte(js), &res) == nil {
			v.Restored = &res
		}
	}
}
