package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/scan"
)

// The issues of scanners' files, per engagement. An issue is one row for each
// ID a tool gives; its assets are rows of their own. Another file adds what is
// new to them and changes nothing that is there.

// ScanImport is one file that was read: what it held, and how much of that
// was new.
type ScanImport struct {
	ID                                   int64
	Eng, TS, By, Tool, File              string
	Size                                 int64
	Issues, Assets, NewIssues, NewAssets int
}

// ScanIssue is one issue. State is new, skipped, finding or lead; Ref is the
// finding's folder. Fresh counts the assets that came after it was taken.
type ScanIssue struct {
	ID                                    int64
	Tool, Key, Title, Severity, Score     string
	Description, Solution, Refs, Evidence string // "" in a list
	State, Ref                            string
	Assets, Fresh                         int
}

// scanBatch is how many assets one statement adds.
const scanBatch = 200

// AddScan merges what a file holds into eng's issues, in one transaction. It
// holds the database's write lock, which others wait for 5 seconds at most:
// the assets go in by statements of many rows.
func (d *DB) AddScan(eng, by, file string, size int64, res scan.Result) (ScanImport, error) {
	im := ScanImport{Eng: eng, TS: d.stamp(), By: by, Tool: res.Tool, File: file, Size: size, Issues: len(res.Issues), Assets: res.Assets}
	err := d.boardTx(eng, func(tx *Tx) error {
		if err := tx.QueryRow(`INSERT INTO scan_imports(eng, ts, by_user, tool, file, size, issues, assets, new_issues, new_assets)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0) RETURNING id`, eng, im.TS, by, im.Tool, file, size, im.Issues, im.Assets).Scan(&im.ID); err != nil {
			return err
		}
		ids, err := tx.addScanIssues(&im, res.Issues)
		if err != nil {
			return err
		}
		if err := tx.addScanAssets(&im, ids, res.Issues); err != nil {
			return err
		}
		if err := tx.countScanAssets(ids); err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE scan_imports SET new_issues = ?, new_assets = ? WHERE id = ?", im.NewIssues, im.NewAssets, im.ID)
		return err
	})
	if err != nil {
		return ScanImport{}, err
	}
	return im, nil
}

// addScanIssues adds the issues that are not there and returns the row of
// each.
func (tx *Tx) addScanIssues(im *ScanImport, issues []scan.Issue) ([]int64, error) {
	add, err := tx.Prepare(`INSERT INTO scan_issues(eng, tool, key, import, title, severity, score, description, solution, refs, evidence)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (eng, tool, key) DO NOTHING RETURNING id`)
	if err != nil {
		return nil, err
	}
	defer add.Close()
	ids := make([]int64, len(issues))
	for i, is := range issues {
		err := add.QueryRow(im.Eng, im.Tool, is.Key, im.ID, is.Title, is.Severity, is.Score, is.Description, is.Solution, is.Refs, is.Evidence).Scan(&ids[i])
		if errors.Is(err, sql.ErrNoRows) { // it is there
			err = tx.QueryRow("SELECT id FROM scan_issues WHERE eng = ? AND tool = ? AND key = ?", im.Eng, im.Tool, is.Key).Scan(&ids[i])
		} else if err == nil {
			im.NewIssues++
		}
		if err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// addScanAssets adds the assets that are not there; ids are the issues' rows.
func (tx *Tx) addScanAssets(im *ScanImport, ids []int64, issues []scan.Issue) error {
	const cols = 6
	insert := func(rows int) string {
		return "INSERT INTO scan_assets(issue, host, url, port, note, import) VALUES " +
			strings.TrimSuffix(strings.Repeat("(?, ?, ?, ?, ?, ?), ", rows), ", ") + " ON CONFLICT DO NOTHING"
	}
	full, err := tx.Prepare(insert(scanBatch))
	if err != nil {
		return err
	}
	defer full.Close()
	args := make([]any, 0, scanBatch*cols)
	count := func(res sql.Result, err error) error {
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		im.NewAssets += int(n)
		args = args[:0]
		return err
	}
	for i, is := range issues {
		for _, a := range is.Assets {
			args = append(args, ids[i], a.Host, a.URL, a.Port, a.Note, im.ID)
			if len(args) == scanBatch*cols {
				if err := count(full.Exec(args...)); err != nil {
					return err
				}
			}
		}
	}
	if len(args) == 0 {
		return nil
	}
	return count(tx.Exec(insert(len(args)/cols), args...))
}

// countScanAssets counts the assets of the issues ids again: all of them, and
// of a taken issue those that came since.
func (tx *Tx) countScanAssets(ids []int64) error {
	b, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE scan_issues SET assets = c.n, fresh = iif(state IN ('finding', 'lead'), c.free, 0)
		FROM (SELECT issue, count(*) AS n, sum(taken = 0) AS free FROM scan_assets
			WHERE issue IN (SELECT value FROM json_each(?)) GROUP BY issue) AS c
		WHERE c.issue = scan_issues.id`, string(b))
	return err
}

// ScanImports lists eng's imports, newest first.
func (d *DB) ScanImports(eng string) ([]ScanImport, error) {
	rows, err := d.Query(`SELECT id, eng, ts, by_user, tool, file, size, issues, assets, new_issues, new_assets
		FROM scan_imports WHERE eng = ? ORDER BY id DESC`, eng)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanImport
	for rows.Next() {
		var im ScanImport
		if err := rows.Scan(&im.ID, &im.Eng, &im.TS, &im.By, &im.Tool, &im.File, &im.Size, &im.Issues, &im.Assets, &im.NewIssues, &im.NewAssets); err != nil {
			return nil, err
		}
		out = append(out, im)
	}
	return out, rows.Err()
}

// ScanIssues lists eng's issues without their texts, as they came.
func (d *DB) ScanIssues(eng string) ([]ScanIssue, error) {
	rows, err := d.Query("SELECT id, tool, key, title, severity, score, state, ref, assets, fresh FROM scan_issues WHERE eng = ? ORDER BY id", eng)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanIssue
	for rows.Next() {
		var is ScanIssue
		if err := rows.Scan(&is.ID, &is.Tool, &is.Key, &is.Title, &is.Severity, &is.Score, &is.State, &is.Ref, &is.Assets, &is.Fresh); err != nil {
			return nil, err
		}
		out = append(out, is)
	}
	return out, rows.Err()
}

// ScanIssue is issue id of eng with its texts.
func (d *DB) ScanIssue(eng string, id int64) (ScanIssue, error) {
	var is ScanIssue
	err := d.QueryRow(`SELECT id, tool, key, title, severity, score, description, solution, refs, evidence, state, ref, assets, fresh
		FROM scan_issues WHERE eng = ? AND id = ?`, eng, id).
		Scan(&is.ID, &is.Tool, &is.Key, &is.Title, &is.Severity, &is.Score, &is.Description, &is.Solution, &is.Refs, &is.Evidence, &is.State, &is.Ref, &is.Assets, &is.Fresh)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanIssue{}, ErrNotFound
	}
	return is, err
}

// ScanAssets are the assets of issue id of eng by host, at most limit (0 =
// all).
func (d *DB) ScanAssets(eng string, id int64, limit int) ([]finding.Asset, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := d.Query(`SELECT a.host, a.url, a.port, a.note FROM scan_assets a JOIN scan_issues i ON i.id = a.issue
		WHERE i.eng = ? AND i.id = ? ORDER BY a.host, a.url, CAST(a.port AS INTEGER) LIMIT ?`, eng, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []finding.Asset
	for rows.Next() {
		var a finding.Asset
		if err := rows.Scan(&a.Host, &a.URL, &a.Port, &a.Note); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil || len(out) > 0 {
		return out, err
	}
	_, err = d.ScanIssue(eng, id) // none, or no such issue
	return nil, err
}

// TakeScanIssue links issue id of eng to what became of it: state finding or
// lead, and its ref. Every asset it has is in there.
func (d *DB) TakeScanIssue(eng string, id int64, state, ref string) error {
	return d.boardTx(eng, func(tx *Tx) error {
		res, err := tx.Exec("UPDATE scan_issues SET state = ?, ref = ?, fresh = 0 WHERE eng = ? AND id = ?", state, ref, eng, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec("UPDATE scan_assets SET taken = 1 WHERE issue = ?", id)
		return err
	})
}
