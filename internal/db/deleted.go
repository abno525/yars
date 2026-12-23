package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
)

// DeletedEngagement is the record of a deleted engagement: numbers and dates,
// no name and no client.
type DeletedEngagement struct {
	Eng, Type, Source, Starts, Ends string
	Findings, Reported              int
	DeletedAt, DeletedBy            string
	Finished                        string // when its files were gone too; "" until then
}

// DeleteEngagement writes the record of r.Eng, deletes its rows (Purge) and
// writes the audit line eng.delete with detail, all or nothing. It is the point
// of no return of a deletion: when it returns nil, it is on the disk. DeletedAt
// is set here. The ID can have a record already, of an engagement whose folder
// somebody put back by hand: the new one replaces it.
func (d *DB) DeleteEngagement(r DeletedEngagement, detail string) error {
	if r.Eng == "" {
		return errors.New("DeleteEngagement: no engagement")
	}
	return d.scrub(r.Eng, func(tx *Tx) error {
		if _, err := tx.Exec(`INSERT INTO deleted_engagements(eng, type, source, starts, ends, findings, reported, deleted_at, deleted_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(eng) DO UPDATE SET type = excluded.type, source = excluded.source, starts = excluded.starts, ends = excluded.ends,
				findings = excluded.findings, reported = excluded.reported, deleted_at = excluded.deleted_at,
				deleted_by = excluded.deleted_by, finished = ''`,
			r.Eng, r.Type, r.Source, r.Starts, r.Ends, r.Findings, r.Reported, tx.stamp(), r.DeletedBy); err != nil {
			return err
		}
		if err := tx.Purge(r.Eng); err != nil {
			return err
		}
		return tx.Audit(r.DeletedBy, "eng.delete", r.Eng, detail)
	})
}

// FinishDeleted deletes rows of eng that came after its record and marks the
// record finished. One that was finished before keeps its time. ErrNotFound,
// and nothing deleted, for an engagement without a record.
func (d *DB) FinishDeleted(eng string) error {
	return d.scrub(eng, func(tx *Tx) error {
		if _, ok, err := deletedEngagement(tx, eng); err != nil {
			return err
		} else if !ok {
			return ErrNotFound
		}
		if err := tx.Purge(eng); err != nil {
			return err
		}
		_, err := tx.Exec("UPDATE deleted_engagements SET finished = ? WHERE eng = ? AND finished = ''", tx.stamp(), eng)
		return err
	})
}

const deletedCols = "eng, type, source, starts, ends, findings, reported, deleted_at, deleted_by, finished"

func scanDeleted(sc interface{ Scan(...any) error }) (DeletedEngagement, error) {
	var r DeletedEngagement
	err := sc.Scan(&r.Eng, &r.Type, &r.Source, &r.Starts, &r.Ends, &r.Findings, &r.Reported, &r.DeletedAt, &r.DeletedBy, &r.Finished)
	return r, err
}

// DeletedEngagement is the record of eng; false when it was not deleted.
func (d *DB) DeletedEngagement(eng string) (DeletedEngagement, bool, error) {
	return deletedEngagement(d, eng)
}

func deletedEngagement(q querier, eng string) (DeletedEngagement, bool, error) {
	r, err := scanDeleted(q.QueryRow("SELECT "+deletedCols+" FROM deleted_engagements WHERE eng = ?", eng))
	if errors.Is(err, sql.ErrNoRows) {
		return DeletedEngagement{}, false, nil
	}
	return r, err == nil, err
}

// DeletedEngagements are all records, the newest first.
func (d *DB) DeletedEngagements() ([]DeletedEngagement, error) {
	rows, err := d.Query("SELECT " + deletedCols + " FROM deleted_engagements ORDER BY deleted_at DESC, eng")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeletedEngagement
	for rows.Next() {
		r, err := scanDeleted(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeletedIDs are the IDs that have a record. A database from before the table
// (one opened read-only is not migrated) has none.
func (d *DB) DeletedIDs() (map[string]bool, error) {
	out := map[string]bool{}
	if has, err := d.hasTable("deleted_engagements"); err != nil || !has {
		return out, err
	}
	ids, err := column(d, "SELECT eng FROM deleted_engagements")
	for _, id := range ids {
		out[id] = true
	}
	return out, err
}

// SweepDeleted deletes the rows that name a deleted engagement: an export or
// a notice that ended after the deletion wrote them. No change counter moves:
// no page shows them.
func (d *DB) SweepDeleted() error {
	return d.scrubbing(func(begin func() (*sql.Tx, error)) error {
		tx, err := begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for _, q := range purgeSQL("IN (SELECT eng FROM deleted_engagements)") {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

// scrub is TxFor on the connection of scrubbing.
func (d *DB) scrub(eng string, fn func(*Tx) error) error {
	return d.scrubbing(func(begin func() (*sql.Tx, error)) error {
		_, err := d.txOn(begin, eng, fn)
		return err
	})
}

// scrubbing gives fn transactions for a deletion. What one commits is on the
// disk when Commit returns: files are removed after it, and the NORMAL of every
// other write can lose the last commits at a power loss. What it deletes is
// overwritten in the file, not only marked free. Both are settings of a
// connection and cannot change inside a transaction, so fn gets a connection
// of its own, which is closed after it.
func (d *DB) scrubbing(fn func(begin func() (*sql.Tx, error)) error) error {
	ctx := context.Background()
	c, err := d.Conn(ctx)
	if err != nil {
		return err
	}
	// never back into the pool with these settings
	defer c.Raw(func(any) error { return driver.ErrBadConn })
	for _, p := range []string{"PRAGMA synchronous=FULL", "PRAGMA secure_delete=ON"} {
		if _, err := c.ExecContext(ctx, p); err != nil {
			return err
		}
	}
	if err := fn(func() (*sql.Tx, error) { return c.BeginTx(ctx, nil) }); err != nil {
		return err
	}
	// the old pages are in the log too. With a reader at work they stay for a
	// later checkpoint; nobody waits for it, and it is no failure
	c.ExecContext(ctx, "PRAGMA busy_timeout=0")
	c.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	return nil
}
