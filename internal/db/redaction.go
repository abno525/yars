package db

import (
	"database/sql"
	"errors"
)

// A file redacted after its original was committed keeps the original
// in the engagement's git history until a director purges it.

// NoteRedaction records that name of finding fid is redacted by by (before
// its commit); a purge noted before is cleared, as the new original is in
// history again. takeBack puts the record back to what it was: the commit was
// not made.
func (d *DB) NoteRedaction(eng, fid, name, by string) (takeBack func() error, err error) {
	var at, user, purged string
	had := false
	err = d.Tx(func(tx *Tx) error {
		err := tx.QueryRow("SELECT at, by_user, purged_at FROM redactions WHERE eng = ? AND fid = ? AND name = ?", eng, fid, name).Scan(&at, &user, &purged)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		had = err == nil
		_, err = tx.Exec(`INSERT INTO redactions(eng, fid, name, at, by_user) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(eng, fid, name) DO UPDATE SET at = excluded.at, by_user = excluded.by_user, purged_at = ''`,
			eng, fid, name, tx.stamp(), by)
		return err
	})
	if err != nil {
		return nil, err
	}
	return func() error {
		if !had {
			_, err := d.Exec("DELETE FROM redactions WHERE eng = ? AND fid = ? AND name = ?", eng, fid, name)
			return err
		}
		_, err := d.Exec("UPDATE redactions SET at = ?, by_user = ?, purged_at = ? WHERE eng = ? AND fid = ? AND name = ?", at, user, purged, eng, fid, name)
		return err
	}, nil
}

// Unpurged names the attachments of finding fid whose originals are still in
// history.
func (d *DB) Unpurged(eng, fid string) (map[string]bool, error) {
	return set[string](d, "SELECT name FROM redactions WHERE eng = ? AND fid = ? AND purged_at = ''", eng, fid)
}

// MarkPurged records that the originals of name were purged and remembers
// their blob ids, so a moved finding cannot bring them back.
func (d *DB) MarkPurged(eng, fid, name string, blobs []string) error {
	return d.Tx(func(tx *Tx) error { return tx.MarkPurged(eng, fid, name, blobs) })
}

// MarkPurged is DB.MarkPurged in this transaction.
func (tx *Tx) MarkPurged(eng, fid, name string, blobs []string) error {
	now := tx.stamp()
	if _, err := tx.Exec(`INSERT INTO redactions(eng, fid, name, at, by_user, purged_at) VALUES (?, ?, ?, ?, '', ?)
		ON CONFLICT(eng, fid, name) DO UPDATE SET purged_at = excluded.purged_at`, eng, fid, name, now, now); err != nil {
		return err
	}
	for _, b := range blobs {
		if _, err := tx.Exec("INSERT OR IGNORE INTO purged_blobs(eng, blob, name, at) VALUES (?, ?, ?, ?)", eng, b, name, now); err != nil {
			return err
		}
	}
	return nil
}

// AddPurgedBlobs remembers blob ids of name ahead of a purge (so nothing
// that fails after the rewrite can lose them) and returns those it did not
// hold yet.
func (d *DB) AddPurgedBlobs(eng, name string, blobs []string) ([]string, error) {
	var added []string
	err := d.Tx(func(tx *Tx) error {
		added = nil
		now := tx.stamp()
		for _, b := range blobs {
			res, err := tx.Exec("INSERT OR IGNORE INTO purged_blobs(eng, blob, name, at) VALUES (?, ?, ?, ?)", eng, b, name, now)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				added = append(added, b)
			}
		}
		return nil
	})
	return added, err
}

// DropPurgedBlobs forgets blob ids AddPurgedBlobs added for a purge that
// did not happen.
func (d *DB) DropPurgedBlobs(eng string, blobs []string) error {
	return d.Tx(func(tx *Tx) error {
		for _, b := range blobs {
			if _, err := tx.Exec("DELETE FROM purged_blobs WHERE eng = ? AND blob = ?", eng, b); err != nil {
				return err
			}
		}
		return nil
	})
}

// PurgedBlobs maps the purged blob ids of an engagement to their file names.
func (d *DB) PurgedBlobs(eng string) (map[string]string, error) {
	return pairs[string, string](d, "SELECT blob, name FROM purged_blobs WHERE eng = ?", eng)
}
