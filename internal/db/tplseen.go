package db

import (
	"database/sql"
	"errors"
)

// TemplateSeen is the version of its template that a team dismissed for a
// finding: the main repository's commit, who and when ("" Commit: none).
type TemplateSeen struct{ Commit, By, At string }

// TemplateSeen returns the dismissed version of a finding's template.
func (d *DB) TemplateSeen(eng, fid string) (TemplateSeen, error) { return templateSeen(d, eng, fid) }

// TemplateSeen reads it inside the transaction.
func (tx *Tx) TemplateSeen(eng, fid string) (TemplateSeen, error) { return templateSeen(tx, eng, fid) }

func templateSeen(q querier, eng, fid string) (TemplateSeen, error) {
	var x TemplateSeen
	err := q.QueryRow("SELECT commit_hash, by_user, at FROM template_seen WHERE eng = ? AND fid = ?", eng, fid).Scan(&x.Commit, &x.By, &x.At)
	if errors.Is(err, sql.ErrNoRows) {
		return TemplateSeen{}, nil
	}
	return x, err
}

// SetTemplateSeen writes the row over the one there, at the transaction's
// time.
func (tx *Tx) SetTemplateSeen(eng, fid, commit, by string) error {
	tx.touch(eng)
	_, err := tx.Exec(`INSERT INTO template_seen(eng, fid, commit_hash, by_user, at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(eng, fid) DO UPDATE SET commit_hash = excluded.commit_hash, by_user = excluded.by_user, at = excluded.at`,
		eng, fid, commit, by, tx.stamp())
	return err
}
