package export

import (
	"time"

	"github.com/abno525/yars/internal/db"
)

// RemoteRow is the row that remembers it, the page or issue which key became at
// the destination e: a finding's ID, or PageKey.
func (e Exporter) RemoteRow(eng, key string, it Item) db.ExportRemote {
	return db.ExportRemote{Destination: e.ID, Eng: eng, Finding: key, Target: e.Target(), RemoteID: it.Remote.ID, Version: it.Remote.Version, URL: it.URL}
}

// Remembered is the page or issue key became at the destination e, false when
// there is none at the address the destination has now.
func (e Exporter) Remembered(d *db.DB, eng, key string) (Remote, bool, error) {
	rm, ok, err := d.ExportRemote(e.ID, eng, key)
	if err != nil || !ok || rm.Target != e.Target() {
		return Remote{}, false, err
	}
	return Remote{ID: rm.RemoteID, Version: rm.Version}, true, nil
}

// Remember stores it for the next send, and the status it was read with. Each
// has its own error: a status is only asked for again, but without the first
// the next send makes another page or issue.
func (e Exporter) Remember(d *db.DB, eng, key string, it Item) (err, statusErr error) {
	rm := e.RemoteRow(eng, key, it)
	if err := d.SetExportRemote(rm); err != nil {
		return err, nil
	}
	if it.Status.Name != "" {
		rm.Status, rm.StatusCat, rm.StatusRead = it.Status.Name, it.Status.Category, time.Now().UTC().Format(time.RFC3339)
		_, statusErr = d.SetExportStatus(rm)
	}
	return nil, statusErr
}
