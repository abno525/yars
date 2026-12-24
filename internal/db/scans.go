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

// ErrScanNotNewest: a later import may have built on this one.
var ErrScanNotNewest = errors.New("only the newest import can be removed")

// ScanImport is one file that was read: what it held, and how much of that
// was new.
type ScanImport struct {
	ID                                   int64
	Eng, TS, By, Tool, File              string
	Size                                 int64
	Issues, Assets, NewIssues, NewAssets int
}

// ScanIssue is one issue. State is new, skipped, finding or lead; Ref is the
// finding's folder, or the lead (L-012). Fresh counts the assets that came after it was taken.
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
		FROM (SELECT i.value AS issue, count(a.issue) AS n, coalesce(sum(a.taken = 0), 0) AS free
			FROM json_each(?) i LEFT JOIN scan_assets a ON a.issue = i.value GROUP BY i.value) AS c
		WHERE c.issue = scan_issues.id`, string(b))
	return err
}

// ScanLink is an issue to link to a finding that is there: its row, the
// finding's folder and the assets the finding has.
type ScanLink struct {
	ID  int64
	Ref string
	Has []finding.Asset
}

// LinkScans links issues of eng to findings that were not made of them: the
// assets a finding does not have stay new to it. Those it has are taken 2, not
// 1 as what a person took: DropScan takes them back. An issue that is not
// there, is skipped or is a lead is passed over.
func (d *DB) LinkScans(eng string, links []ScanLink) error {
	return d.boardTx(eng, func(tx *Tx) error {
		const open = "eng = ? AND id = ? AND state IN ('new', 'finding')"
		take, err := tx.Prepare("UPDATE scan_assets SET taken = 2 WHERE issue = ? AND host = ? AND url = ? AND port = ? AND taken = 0")
		if err != nil {
			return err
		}
		defer take.Close()
		ids := make([]int64, len(links))
		for i, l := range links {
			ids[i] = l.ID
			// what another finding had is not in this one
			if _, err := tx.Exec("UPDATE scan_assets SET taken = 0 WHERE issue IN (SELECT id FROM scan_issues WHERE "+open+" AND ref <> ?)", eng, l.ID, l.Ref); err != nil {
				return err
			}
			res, err := tx.Exec("UPDATE scan_issues SET state = 'finding', ref = ? WHERE "+open, l.Ref, eng, l.ID)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				continue
			}
			for _, a := range l.Has {
				if _, err := take.Exec(l.ID, strings.TrimSpace(a.Host), strings.TrimSpace(a.URL), strings.TrimSpace(a.Port)); err != nil {
					return err
				}
			}
		}
		return tx.countScanAssets(ids)
	})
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

// ScanImport is import id of eng.
func (d *DB) ScanImport(eng string, id int64) (ScanImport, error) {
	var im ScanImport
	err := d.QueryRow(`SELECT id, eng, ts, by_user, tool, file, size, issues, assets, new_issues, new_assets
		FROM scan_imports WHERE eng = ? AND id = ?`, eng, id).
		Scan(&im.ID, &im.Eng, &im.TS, &im.By, &im.Tool, &im.File, &im.Size, &im.Issues, &im.Assets, &im.NewIssues, &im.NewAssets)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanImport{}, ErrNotFound
	}
	return im, err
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
	out, err := scanAssetRows(d.Query(`SELECT a.host, a.url, a.port, a.note FROM scan_assets a JOIN scan_issues i ON i.id = a.issue
		WHERE i.eng = ? AND i.id = ? ORDER BY a.host, a.url, CAST(a.port AS INTEGER) LIMIT ?`, eng, id, limit))
	if err != nil || len(out) > 0 {
		return out, err
	}
	_, err = d.ScanIssue(eng, id) // none, or no such issue
	return nil, err
}

func scanAssetRows(rows *sql.Rows, err error) ([]finding.Asset, error) {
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
	return out, rows.Err()
}

// TakeScanIssue links issue id of eng to what became of it: state finding or
// lead, and its ref. Every asset it has is in there.
func (d *DB) TakeScanIssue(eng string, id int64, state, ref string) error {
	return d.TakeScanIssues(eng, []int64{id}, state, ref)
}

// TakeScanIssues is TakeScanIssue for the issues ids, each named once: all of
// them become one finding, or none is linked.
func (d *DB) TakeScanIssues(eng string, ids []int64, state, ref string) error {
	return d.boardTx(eng, func(tx *Tx) error { return tx.takeScanIssues(eng, ids, state, ref) })
}

func (tx *Tx) takeScanIssues(eng string, ids []int64, state, ref string) error {
	b, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	res, err := tx.Exec("UPDATE scan_issues SET state = ?, ref = ?, fresh = 0 WHERE eng = ? AND id IN (SELECT value FROM json_each(?))", state, ref, eng, string(b))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != int64(len(ids)) {
		return ErrNotFound
	}
	_, err = tx.Exec("UPDATE scan_assets SET taken = 1 WHERE issue IN (SELECT value FROM json_each(?))", string(b))
	return err
}

// LeadScanIssue puts the lead n with its messages on the board of n.Eng and
// links issue id to it, both or neither. ref names a lead by its number.
func (d *DB) LeadScanIssue(id int64, n Note, texts []string, ref func(num int) string) (num int, err error) {
	err = d.boardTx(n.Eng, func(tx *Tx) (err error) {
		if num, err = tx.createNote(n, texts...); err != nil {
			return err
		}
		return tx.takeScanIssues(n.Eng, []int64{id}, "lead", ref(num))
	})
	if err != nil {
		return 0, err
	}
	return num, nil
}

// ScanAssetsOf are the assets of every issue of eng linked to ref, by host, at
// most limit (0 = all). ref is a finding's folder or a lead.
func (d *DB) ScanAssetsOf(eng, ref string, limit int) ([]finding.Asset, error) {
	if limit <= 0 {
		limit = -1
	}
	return scanAssetRows(d.Query(`SELECT a.host, a.url, a.port, a.note FROM scan_assets a JOIN scan_issues i ON i.id = a.issue
		WHERE i.eng = ? AND i.ref = ? AND i.state IN ('finding', 'lead') ORDER BY a.host, a.url, CAST(a.port AS INTEGER) LIMIT ?`, eng, ref, limit))
}

// NewScanAssets are the assets of an issue of eng that its finding or lead does
// not have, by host, at most limit.
func (d *DB) NewScanAssets(eng string, id int64, limit int) ([]finding.Asset, error) {
	return scanAssetRows(d.Query(`SELECT a.host, a.url, a.port, a.note FROM scan_assets a JOIN scan_issues i ON i.id = a.issue
		WHERE i.eng = ? AND i.id = ? AND a.taken = 0 ORDER BY a.host, a.url, CAST(a.port AS INTEGER) LIMIT ?`, eng, id, limit))
}

// TellScanLead posts user's message text to lead num of eng, which has every
// asset of issue id then, both or neither; ref is the lead's name.
func (d *DB) TellScanLead(eng string, id int64, num int, ref, user, text string) error {
	return d.boardTx(eng, func(tx *Tx) error {
		if _, _, err := tx.openNote(eng, num); err != nil {
			return err
		}
		if _, err := tx.addEntry(eng, num, user, KindMsg, text); err != nil {
			return err
		}
		return tx.takeScanIssues(eng, []int64{id}, "lead", ref)
	})
}

// MoveScanRef links the issues of eng that are the lead from to the finding in
// the folder to, which has every asset of them.
func (d *DB) MoveScanRef(eng, from, to string) error {
	return d.boardTx(eng, func(tx *Tx) error {
		if _, err := tx.Exec("UPDATE scan_assets SET taken = 1 WHERE issue IN (SELECT id FROM scan_issues WHERE eng = ? AND state = 'lead' AND ref = ?)", eng, from); err != nil {
			return err
		}
		_, err := tx.Exec("UPDATE scan_issues SET state = 'finding', ref = ?, fresh = 0 WHERE eng = ? AND state = 'lead' AND ref = ?", to, eng, from)
		return err
	})
}

// MergeScanRef links the issues of eng that became the finding in the folder
// from to the one in the folder to, which got its assets. What was new to the
// first is new to the other.
func (d *DB) MergeScanRef(eng, from, to string) error {
	return d.boardTx(eng, func(tx *Tx) error {
		_, err := tx.Exec("UPDATE scan_issues SET ref = ? WHERE eng = ? AND state = 'finding' AND ref = ?", to, eng, from)
		return err
	})
}

// freeScanIssues takes the link off the issues gone of eng, whose findings are
// not there any more: they are new, and none of their assets is taken.
func (tx *Tx) freeScanIssues(eng string, gone []int64) error {
	if len(gone) == 0 {
		return nil
	}
	b, err := json.Marshal(gone)
	if err != nil {
		return err
	}
	const linked = "eng = ? AND state = 'finding' AND id IN (SELECT value FROM json_each(?))"
	if _, err := tx.Exec("UPDATE scan_assets SET taken = 0 WHERE issue IN (SELECT id FROM scan_issues WHERE "+linked+")", eng, string(b)); err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE scan_issues SET state = 'new', ref = '', fresh = 0 WHERE "+linked, eng, string(b))
	return err
}

// SkipScanIssues moves those of eng's issues ids that are new to skipped, or
// with skip false the skipped ones back, and returns how many moved. gone are
// the ones linked to a finding that is not there any more: they count as new.
func (d *DB) SkipScanIssues(eng string, ids, gone []int64, skip bool) (int, error) {
	from, to := "new", "skipped"
	if !skip {
		from, to = to, from
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return 0, err
	}
	var n int64
	err = d.boardTx(eng, func(tx *Tx) error {
		if err := tx.freeScanIssues(eng, gone); err != nil {
			return err
		}
		res, err := tx.Exec("UPDATE scan_issues SET state = ? WHERE eng = ? AND state = ? AND id IN (SELECT value FROM json_each(?))", to, eng, from, string(b))
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// DropScan takes back import id of eng, which must be its newest: the issues
// it brought that nobody took, the assets it brought to other issues that
// nobody took, and its own row. What was taken stays. gone is as in
// SkipScanIssues. linked are the issues LinkScans linked: one without an asset
// that a person took is taken by nobody.
func (d *DB) DropScan(eng string, id int64, gone []int64, linked ...int64) error {
	links, err := json.Marshal(append([]int64{}, linked...)) // [], never null
	if err != nil {
		return err
	}
	return d.boardTx(eng, func(tx *Tx) error {
		var there bool
		var newest int64
		if err := tx.QueryRow("SELECT COALESCE(max(id = ?), 0), COALESCE(max(id), 0) FROM scan_imports WHERE eng = ?", id, eng).Scan(&there, &newest); err != nil {
			return err
		}
		switch {
		case !there:
			return ErrNotFound
		case id != newest:
			return ErrScanNotNewest
		}
		if err := tx.freeScanIssues(eng, gone); err != nil {
			return err
		}
		const own = `eng = ?1 AND import = ?2 AND (state IN ('new', 'skipped') OR state = 'finding' AND id IN (SELECT value FROM json_each(?3))
			AND NOT EXISTS (SELECT 1 FROM scan_assets a WHERE a.issue = scan_issues.id AND a.taken = 1))`
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{"DELETE FROM scan_assets WHERE issue IN (SELECT id FROM scan_issues WHERE " + own + ")", []any{eng, id, string(links)}},
			{"DELETE FROM scan_issues WHERE " + own, []any{eng, id, string(links)}},
			{"DELETE FROM scan_assets WHERE issue IN (SELECT id FROM scan_issues WHERE eng = ?) AND import = ? AND taken <> 1", []any{eng, id}},
			{"DELETE FROM scan_imports WHERE eng = ? AND id = ?", []any{eng, id}},
		} {
			if _, err := tx.Exec(q.sql, q.args...); err != nil {
				return err
			}
		}
		if err := dropScanTemplates(tx.Tx); err != nil {
			return err
		}
		var ids []int64
		rows, err := tx.Query("SELECT id FROM scan_issues WHERE eng = ?", eng)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i int64
			if err := rows.Scan(&i); err != nil {
				return err
			}
			ids = append(ids, i)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return tx.countScanAssets(ids)
	})
}
