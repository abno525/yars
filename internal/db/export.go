package db

import (
	"database/sql"
	"errors"
)

// ExportRecord is one export: a download or a send to a destination.
// Findings is JSON (the web's per-finding results); SentAs names whose keys
// sent it ("pen1, server"; "" for files).
type ExportRecord struct {
	ID                       int64
	TS, By, Eng, Destination string
	Findings                 string
	OK                       bool
	Error, URL, SentAs       string
}

// AddExport records an export and returns its id.
func (d *DB) AddExport(r ExportRecord) (int64, error) {
	if r.Findings == "" {
		r.Findings = "[]"
	}
	res, err := d.Exec(`INSERT INTO export_history(ts, by_user, eng, destination, findings, ok, error, url, sent_as)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, d.stamp(), r.By, r.Eng, r.Destination, r.Findings, r.OK, r.Error, r.URL, r.SentAs)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const exportCols = "id, ts, by_user, eng, destination, findings, ok, error, url, sent_as"

func scanExport(s interface{ Scan(...any) error }) (ExportRecord, error) {
	var r ExportRecord
	err := s.Scan(&r.ID, &r.TS, &r.By, &r.Eng, &r.Destination, &r.Findings, &r.OK, &r.Error, &r.URL, &r.SentAs)
	return r, err
}

// Exports lists an engagement's newest limit exports, newest first.
func (d *DB) Exports(eng string, limit int) ([]ExportRecord, error) {
	rows, err := d.Query("SELECT "+exportCols+" FROM export_history WHERE eng = ? ORDER BY id DESC LIMIT ?", eng, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExportRecord
	for rows.Next() {
		r, err := scanExport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ExportRemote is the page or issue a finding became at a destination:
// Target is the service address and project or space it lives in, RemoteID
// the Jira issue key or Confluence page id, Version the page version. Status
// is the issue's status by name and StatusCat its category (new,
// indeterminate, done, unknown, notfound), both as read at StatusRead ("" =
// never read). StatusTried is the last try to read it, also one that failed.
type ExportRemote struct {
	Destination, Eng, Finding string
	Target, RemoteID          string
	Version                   int
	URL, Updated              string
	Status, StatusCat         string
	StatusRead, StatusTried   string
}

const remoteCols = "destination, eng, finding, target, remote_id, version, url, updated, status, status_cat, status_read, status_tried"

func scanRemote(s interface{ Scan(...any) error }) (ExportRemote, error) {
	var r ExportRemote
	err := s.Scan(&r.Destination, &r.Eng, &r.Finding, &r.Target, &r.RemoteID, &r.Version, &r.URL, &r.Updated, &r.Status, &r.StatusCat, &r.StatusRead, &r.StatusTried)
	return r, err
}

// SetExportRemote remembers (or replaces) a finding's page or issue. The
// status is not set (see SetExportStatus): the same issue keeps it, another
// one has none yet.
func (d *DB) SetExportRemote(r ExportRemote) error {
	const same = "CASE WHEN target = excluded.target AND remote_id = excluded.remote_id THEN "
	_, err := d.Exec(`INSERT INTO export_remote(destination, eng, finding, target, remote_id, version, url, updated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(destination, eng, finding) DO UPDATE SET
			status = `+same+`status ELSE '' END, status_cat = `+same+`status_cat ELSE '' END,
			status_read = `+same+`status_read ELSE '' END, status_tried = `+same+`status_tried ELSE '' END,
			target = excluded.target, remote_id = excluded.remote_id,
			version = excluded.version, url = excluded.url, updated = excluded.updated`,
		r.Destination, r.Eng, r.Finding, r.Target, r.RemoteID, r.Version, r.URL, d.stamp())
	return err
}

// SetExportStatus stores what was read of r's issue: its Status, StatusCat and
// StatusRead. The row must still have r's target and remote id; false when it
// has not, since a send made another issue meanwhile or the engagement was
// deleted. Updated stays: the newest send is still the newest row.
func (d *DB) SetExportStatus(r ExportRemote) (bool, error) {
	return d.setRemote(r, "status = ?, status_cat = ?, status_read = ?, status_tried = ?", r.Status, r.StatusCat, r.StatusRead, r.StatusRead)
}

// SetExportTried stores when a read of r's issue failed; the status and the
// time it was read stay. False as SetExportStatus.
func (d *DB) SetExportTried(r ExportRemote, at string) (bool, error) {
	return d.setRemote(r, "status_tried = ?", at)
}

func (d *DB) setRemote(r ExportRemote, set string, args ...any) (bool, error) {
	res, err := d.Exec("UPDATE export_remote SET "+set+" WHERE destination = ? AND eng = ? AND finding = ? AND target = ? AND remote_id = ?",
		append(args, r.Destination, r.Eng, r.Finding, r.Target, r.RemoteID)...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ExportRemote returns a finding's remembered page or issue.
func (d *DB) ExportRemote(dest, eng, finding string) (ExportRemote, bool, error) {
	r, err := scanRemote(d.QueryRow("SELECT "+remoteCols+" FROM export_remote WHERE destination = ? AND eng = ? AND finding = ?", dest, eng, finding))
	if errors.Is(err, sql.ErrNoRows) {
		return ExportRemote{Destination: dest, Eng: eng, Finding: finding}, false, nil
	}
	return r, err == nil, err
}

// ExportRemotes lists the pages and issues a finding became, in the order of
// the destinations' names.
func (d *DB) ExportRemotes(eng, finding string) ([]ExportRemote, error) {
	return d.remotes("WHERE eng = ? AND finding = ? ORDER BY destination", eng, finding)
}

// Trackers lists the pages and issues a finding became, the newest send first.
func (d *DB) Trackers(eng, finding string) ([]ExportRemote, error) {
	return d.remotes("WHERE eng = ? AND finding = ? ORDER BY updated DESC, destination", eng, finding)
}

// TrackersOf lists those of an engagement's findings, the newest send first.
func (d *DB) TrackersOf(eng string) ([]ExportRemote, error) {
	return d.remotes("WHERE eng = ? ORDER BY updated DESC, destination, finding", eng)
}

// AllExportRemotes lists every page and issue, the one whose status was tried
// the longest ago first.
func (d *DB) AllExportRemotes() ([]ExportRemote, error) {
	return d.remotes("ORDER BY status_tried, destination, eng, finding")
}

func (d *DB) remotes(where string, args ...any) ([]ExportRemote, error) {
	rows, err := d.Query("SELECT "+remoteCols+" FROM export_remote "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExportRemote
	for rows.Next() {
		r, err := scanRemote(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SentFile is a file YARS uploaded to a finding's issue: its name there, the
// SHA-256 of its bytes in hex, and the service's id of it.
type SentFile struct{ Name, SHA256, RemoteID string }

// ExportFiles is what YARS uploaded to one target of one destination for an
// engagement. Every call is stored at once: a stop or a second send in between
// loses no file.
type ExportFiles struct {
	d                 *DB
	dest, target, eng string
}

// ExportFiles is the uploads of eng to the target (as ExportRemote.Target) of
// the destination dest.
func (d *DB) ExportFiles(dest, target, eng string) *ExportFiles {
	return &ExportFiles{d, dest, target, eng}
}

// List is what was uploaded for a finding, by name, then by id.
func (e *ExportFiles) List(finding string) ([]SentFile, error) {
	rows, err := e.d.Query(`SELECT name, sha256, remote_id FROM export_files
		WHERE destination = ? AND target = ? AND eng = ? AND finding = ? ORDER BY name, remote_id`, e.dest, e.target, e.eng, finding)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SentFile
	for rows.Next() {
		var f SentFile
		if err := rows.Scan(&f.Name, &f.SHA256, &f.RemoteID); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// Add remembers an uploaded file of a finding (or replaces the one of its id).
func (e *ExportFiles) Add(finding string, f SentFile) error {
	_, err := e.d.Exec(`INSERT INTO export_files(destination, target, eng, finding, remote_id, name, sha256) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(destination, target, eng, finding, remote_id) DO UPDATE SET name = excluded.name, sha256 = excluded.sha256`,
		e.dest, e.target, e.eng, finding, f.RemoteID, f.Name, f.SHA256)
	return err
}

// Drop forgets an uploaded file of a finding; one that is not remembered is no
// error.
func (e *ExportFiles) Drop(finding, remoteID string) error {
	_, err := e.d.Exec("DELETE FROM export_files WHERE destination = ? AND target = ? AND eng = ? AND finding = ? AND remote_id = ?",
		e.dest, e.target, e.eng, finding, remoteID)
	return err
}

// SentCount is how many findings of an engagement a destination has a page or
// an issue of.
type SentCount struct {
	Destination string
	Findings    int
}

// SentCounts counts eng's findings with a page or an issue by destination, in
// the order of their names.
func (d *DB) SentCounts(eng string) ([]SentCount, error) {
	rows, err := d.Query("SELECT destination, count(*) FROM export_remote WHERE eng = ? GROUP BY destination ORDER BY destination", eng)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SentCount
	for rows.Next() {
		var n SentCount
		if err := rows.Scan(&n.Destination, &n.Findings); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SwapExportFindings replaces an export's findings JSON when it is still
// old; false when another request changed it first.
func (d *DB) SwapExportFindings(id int64, old, new string) (bool, error) {
	res, err := d.Exec("UPDATE export_history SET findings = ? WHERE id = ? AND findings = ?", new, id, old)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Export returns one export by id.
func (d *DB) Export(id int64) (ExportRecord, bool, error) {
	r, err := scanExport(d.QueryRow("SELECT "+exportCols+" FROM export_history WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}
