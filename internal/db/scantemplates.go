package db

import (
	"database/sql"
	"errors"
)

// The template a scanner's issue starts its draft from, for the whole server:
// one row for each ID a tool gives.

// ScanTemplate is the slug linked to the issue key of tool, "" for none. The
// template may be gone.
func (d *DB) ScanTemplate(tool, key string) (string, error) {
	var slug string
	err := d.QueryRow("SELECT template FROM scan_templates WHERE tool = ? AND key = ?", tool, key).Scan(&slug)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return slug, err
}

// LinkScanTemplate links what issue id of eng is to its scanner to the
// template slug, or with "" to none, in every engagement.
func (d *DB) LinkScanTemplate(eng string, id int64, slug, by string) error {
	return d.boardTx(eng, func(tx *Tx) error {
		var tool, key string
		err := tx.QueryRow("SELECT tool, key FROM scan_issues WHERE eng = ? AND id = ?", eng, id).Scan(&tool, &key)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if slug == "" {
			_, err = tx.Exec("DELETE FROM scan_templates WHERE tool = ? AND key = ?", tool, key)
			return err
		}
		_, err = tx.Exec(`INSERT INTO scan_templates(tool, key, template, by_user, ts) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (tool, key) DO UPDATE SET template = excluded.template, by_user = excluded.by_user, ts = excluded.ts`, tool, key, slug, by, d.stamp())
		return err
	})
}

// dropScanTemplates deletes the links no issue has any more whose key can be
// an engagement's own text: a CSV file's is a title, and that of the SARIF
// file YARS writes names the engagement. The others are a scanner's numbers.
func dropScanTemplates(tx *sql.Tx) error {
	_, err := tx.Exec(`DELETE FROM scan_templates WHERE tool IN ('csv', 'sarif:YARS')
		AND (tool, key) NOT IN (SELECT tool, key FROM scan_issues WHERE tool IN ('csv', 'sarif:YARS'))`)
	return err
}
