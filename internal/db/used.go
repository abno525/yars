package db

import "database/sql"

// Gone is a finding whose folder is deleted: ID as the finding had it, and
// Number, the ID its number is known by (F-012 also for F-12).
type Gone struct{ ID, Number string }

// FindingsGone records that the numbers of the findings gone of eng were
// used, so Known reports them, and gives back the leads they were made of: such
// a lead has no finding again, keeps its state, gets a KindGone entry by user,
// and the scan issues of the finding are the lead's. leads are the numbers of
// those leads. All of it is written, or nothing.
//
// An archived engagement is not refused: the folder is gone already.
func (d *DB) FindingsGone(eng, user string, gone []Gone) (leads []int, err error) {
	stx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer stx.Rollback() // nothing after a commit
	tx := &Tx{Tx: stx, now: d.now}
	for _, g := range gone {
		if _, err := tx.Exec("INSERT OR IGNORE INTO used_numbers(eng, fid) VALUES (?, ?)", eng, g.Number); err != nil {
			return nil, err
		}
		nums, err := tx.leadsOf(eng, g.ID)
		if err != nil {
			return nil, err
		}
		for _, num := range nums {
			if err := tx.freeLead(eng, num, user, g.ID); err != nil {
				return nil, err
			}
		}
		leads = append(leads, nums...)
	}
	return leads, stx.Commit()
}

// leadsOf are the numbers of the notes of eng that became finding fid.
func (tx *Tx) leadsOf(eng, fid string) ([]int, error) {
	if fid == "" || fid == pendingFinding {
		return nil, nil
	}
	return ints(tx.Query("SELECT num FROM board_notes WHERE eng = ? AND finding = ? ORDER BY num", eng, fid))
}

func ints(rows *sql.Rows, err error) ([]int, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var n int
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// freeLead takes the link to finding fid, which is gone, off note num.
func (tx *Tx) freeLead(eng string, num int, user, fid string) error {
	if _, err := tx.Exec("UPDATE board_notes SET finding = '' WHERE eng = ? AND num = ?", eng, num); err != nil {
		return err
	}
	// ref is the finding's folder: its ID, or that and the title's slug
	if _, err := tx.Exec("UPDATE scan_issues SET state = 'lead', ref = printf('L-%03d', ?1) WHERE eng = ?2 AND state = 'finding' AND (ref = ?3 OR substr(ref, 1, length(?3) + 1) = ?3 || '-')",
		num, eng, fid); err != nil {
		return err
	}
	_, err := tx.addEntry(eng, num, user, KindGone, fid)
	return err
}

// LedFindings are the findings that eng's notes are linked to, by ID.
func (d *DB) LedFindings(eng string) ([]string, error) {
	return column(d, "SELECT DISTINCT finding FROM board_notes WHERE eng = ? AND finding NOT IN ('', ?) ORDER BY finding", eng, pendingFinding)
}
