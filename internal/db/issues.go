package db

import (
	"database/sql"
	"errors"
)

// ReportIssue is one issued version of an engagement's report. Findings is
// a JSON list of finding IDs in the report's order (see store.NewIssue);
// Commit the engagement's commit it was made from; SHA256 and Size are the
// stored file's.
type ReportIssue struct {
	ID                                 int64
	Eng, Version, Status, TS, By, Note string
	Findings, Commit, SHA256, Filename string
	Size                               int64
}

var (
	ErrIssueTaken     = errors.New("that version is issued already")
	ErrIssueNotNewest = errors.New("only the newest version can be removed")
)

const issueCols = "id, eng, version, status, ts, by_user, note, findings, commit_id, sha256, size, filename"

func scanIssue(s interface{ Scan(...any) error }) (ReportIssue, error) {
	var r ReportIssue
	err := s.Scan(&r.ID, &r.Eng, &r.Version, &r.Status, &r.TS, &r.By, &r.Note, &r.Findings, &r.Commit, &r.SHA256, &r.Size, &r.Filename)
	return r, err
}

// AddIssue records an issued version and returns it with its ID. TS is the
// caller's, as the report prints the same time: UTC, written as stamp does.
func (tx *Tx) AddIssue(r ReportIssue) (ReportIssue, error) {
	tx.touch(r.Eng)
	if r.Findings == "" {
		r.Findings = "[]"
	}
	res, err := tx.Exec(`INSERT INTO report_issues(eng, version, status, ts, by_user, note, findings, commit_id, sha256, size, filename)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(eng, version) DO NOTHING`,
		r.Eng, r.Version, r.Status, r.TS, r.By, r.Note, r.Findings, r.Commit, r.SHA256, r.Size, r.Filename)
	if err != nil {
		return r, err
	}
	switch n, err := res.RowsAffected(); {
	case err != nil:
		return r, err
	case n == 0:
		return r, ErrIssueTaken
	}
	r.ID, err = res.LastInsertId()
	return r, err
}

// DropIssue forgets an issued version. Only the newest goes: the table in
// every later report names the ones before it.
func (tx *Tx) DropIssue(eng, version string) error {
	tx.touch(eng)
	last, err := tx.LastIssue(eng)
	if err != nil {
		return err
	}
	if last != version {
		switch _, ok, err := issue(tx, eng, version); {
		case err != nil:
			return err
		case !ok:
			return ErrNotFound
		}
		return ErrIssueNotNewest
	}
	_, err = tx.Exec("DELETE FROM report_issues WHERE eng = ? AND version = ?", eng, version)
	return err
}

// LastIssue is the version issued last ("" for none).
func (tx *Tx) LastIssue(eng string) (string, error) {
	var v string
	err := tx.QueryRow("SELECT version FROM report_issues WHERE eng = ? ORDER BY id DESC LIMIT 1", eng).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// Issues lists an engagement's issued versions, newest first.
func (d *DB) Issues(eng string) ([]ReportIssue, error) {
	return d.issues("WHERE eng = ? ORDER BY id DESC", eng)
}

// AllIssues lists the issued versions of every engagement, oldest first; ok
// is false when the database is from before there were any (one opened
// read-only is not migrated).
func (d *DB) AllIssues() (is []ReportIssue, ok bool, err error) {
	if ok, err = d.hasTable("report_issues"); err != nil || !ok {
		return nil, false, err
	}
	is, err = d.issues("ORDER BY eng, id")
	return is, err == nil, err
}

func (d *DB) issues(where string, args ...any) ([]ReportIssue, error) {
	rows, err := d.Query("SELECT "+issueCols+" FROM report_issues "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportIssue
	for rows.Next() {
		r, err := scanIssue(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Issue returns one issued version.
func (d *DB) Issue(eng, version string) (ReportIssue, bool, error) { return issue(d, eng, version) }

func issue(q querier, eng, version string) (ReportIssue, bool, error) {
	r, err := scanIssue(q.QueryRow("SELECT "+issueCols+" FROM report_issues WHERE eng = ? AND version = ?", eng, version))
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}
