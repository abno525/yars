package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
)

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

// ViolationHash identifies one place a rule found something, for dismissals,
// stored results and comments: the target (section, row, title) and the
// quote, so that a dismissal covers that one result row only (the same
// wording elsewhere still counts).
func ViolationHash(target, quote string) string {
	if quote == "" {
		return shortHash("\x00" + target)
	}
	return shortHash(target + "\x00" + quote)
}

// SaidHash is ViolationHash for a result without a quote whose rule can say
// several things about one place (a script, an AI rule): its message tells it
// from the others. A pattern or a built-in rule has one result without a quote
// in a place, and that keeps ViolationHash, also when its message is edited.
func SaidHash(target, message string) string {
	return shortHash("\x00" + target + "\x00" + message)
}

// LegacyHash is how dismissals made before they were per row were keyed:
// by the quote alone (one covered the quote in every place).
func LegacyHash(quote string) string { return shortHash(quote) }

// EarlierHash is what a dismissal of r's row was keyed by before: its quote
// alone, or without a quote its place alone. The first run that finds such a
// row settles it (the store's finishCheck).
func EarlierHash(r CheckResult) string {
	if r.Quote == "" {
		return ViolationHash(r.Target, "")
	}
	return LegacyHash(r.Quote)
}

// Lookup finds the dismissal of r's row in ds: its own, or an earlier one
// (EarlierHash), which still covers it.
func Lookup(ds map[string]Dismissal, r CheckResult) (Dismissal, bool) {
	if d, ok := ds[DismissKey(r.Rule, r.QuoteHash)]; ok {
		return d, true
	}
	d, ok := ds[DismissKey(r.Rule, EarlierHash(r))]
	return d, ok
}

// dismissalsByMessage (schema v60) keys what scripts and AI rules say without a
// quote by their message too (SaidHash), in the stored results and in the
// dismissals. Until then a dismissal covered whatever the rule said about that
// place: it goes on for the message it was given for, and for the one the
// latest run has there, so nothing opens by the upgrade. A run without steps
// (before v10) does not say what kind its rules were: its rows keep their key,
// and so does a dismissal with such a row or with no row at all.
func dismissalsByMessage(tx *sql.Tx) error {
	type place struct{ eng, fid, rule, target string }
	type said struct{ message, started string }
	type row struct {
		id int64
		place
		said
		qh string
	}
	rows, err := tx.Query(`SELECT r.rowid, c.eng, c.fid, r.rule, r.target, r.message, c.started, r.quote_hash FROM check_results r
		JOIN check_runs c ON c.id = r.run_id JOIN check_steps s ON s.run_id = r.run_id AND s.rule = r.rule
		WHERE r.quote = '' AND s.kind IN ('script', 'ai') AND r.target NOT IN ('rules', 'ai') AND r.target NOT LIKE 'more:%'
		ORDER BY r.run_id, r.rowid`)
	if err != nil {
		return err
	}
	var all []row
	for rows.Next() {
		var x row
		if err := rows.Scan(&x.id, &x.eng, &x.fid, &x.rule, &x.target, &x.message, &x.started, &x.qh); err != nil {
			rows.Close()
			return err
		}
		all = append(all, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	at := map[place][]said{} // what was said there, the oldest run first
	for _, x := range all {
		if x.qh != ViolationHash(x.target, "") {
			continue
		}
		at[x.place] = append(at[x.place], x.said)
		if _, err := tx.Exec("UPDATE check_results SET quote_hash = ? WHERE rowid = ?", SaidHash(x.target, x.message), x.id); err != nil {
			return err
		}
	}
	for p, l := range at {
		old := []any{p.eng, p.fid, p.rule, ViolationHash(p.target, "")}
		var given string
		err := tx.QueryRow("SELECT at FROM dismissals WHERE eng = ? AND fid = ? AND rule = ? AND quote_hash = ?", old...).Scan(&given)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		now := l[len(l)-1]
		then := now
		for _, s := range l {
			if s.started <= given {
				then = s
			}
		}
		for _, s := range []said{then, now} {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO dismissals(eng, fid, rule, quote_hash, level, by_user, at, reason, covers)
				SELECT eng, fid, rule, ?, level, by_user, at, reason, covers FROM dismissals WHERE eng = ? AND fid = ? AND rule = ? AND quote_hash = ?`,
				append([]any{SaidHash(p.target, s.message)}, old...)...); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DELETE FROM dismissals WHERE eng = ?1 AND fid = ?2 AND rule = ?3 AND quote_hash = ?4 AND NOT EXISTS (
			SELECT 1 FROM check_results r JOIN check_runs c ON c.id = r.run_id WHERE c.eng = ?1 AND c.fid = ?2 AND r.rule = ?3 AND r.quote_hash = ?4)`, old...); err != nil {
			return err
		}
	}
	return nil
}

// endCopiedLegacy (schema v17) ends each old quote-only dismissal of a
// quote a stored result has: perRowDismissals gave it a copy for every
// place a run stored (made sure here), so it covers those and no new
// place. One no run ever stored a result for stays until a run finds its
// quote (finishCheck turns it into copies then).
func endCopiedLegacy(tx *sql.Tx) error {
	type res struct{ eng, fid, rule, target, qt string }
	rows, err := tx.Query(`SELECT c.eng, c.fid, r.rule, r.target, r.quote FROM check_results r
		JOIN check_runs c ON c.id = r.run_id WHERE r.quote != ''`)
	if err != nil {
		return err
	}
	var all []res
	for rows.Next() {
		var x res
		if err := rows.Scan(&x.eng, &x.fid, &x.rule, &x.target, &x.qt); err != nil {
			rows.Close()
			return err
		}
		all = append(all, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	type key struct{ eng, fid, rule, qh string }
	ended := map[key]bool{}
	for _, x := range all {
		old := key{x.eng, x.fid, x.rule, LegacyHash(x.qt)}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO dismissals(eng, fid, rule, quote_hash, level, by_user, at, reason)
			SELECT eng, fid, rule, ?, level, by_user, at, reason FROM dismissals WHERE eng = ? AND fid = ? AND rule = ? AND quote_hash = ?`,
			ViolationHash(x.target, x.qt), old.eng, old.fid, old.rule, old.qh); err != nil {
			return err
		}
		ended[old] = true
	}
	for k := range ended {
		if _, err := tx.Exec("DELETE FROM dismissals WHERE eng = ? AND fid = ? AND rule = ? AND quote_hash = ?", k.eng, k.fid, k.rule, k.qh); err != nil {
			return err
		}
	}
	return nil
}

// perRowDismissals (schema v14) keys the stored check results by target and
// quote (ViolationHash) instead of by quote alone, and gives each dismissal
// made before a copy for every place a run found its quote, so the old
// dismissals keep covering what they covered. A dismissal no run ever
// stored a result for stays as it is (Lookup still finds it).
func perRowDismissals(tx *sql.Tx) error {
	type res struct {
		id                         int64
		eng, fid, rule, target, qt string
	}
	rows, err := tx.Query(`SELECT r.rowid, c.eng, c.fid, r.rule, r.target, r.quote FROM check_results r
		JOIN check_runs c ON c.id = r.run_id WHERE r.quote != ''`)
	if err != nil {
		return err
	}
	var all []res
	for rows.Next() {
		var x res
		if err := rows.Scan(&x.id, &x.eng, &x.fid, &x.rule, &x.target, &x.qt); err != nil {
			rows.Close()
			return err
		}
		all = append(all, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, x := range all {
		if _, err := tx.Exec("UPDATE check_results SET quote_hash = ? WHERE rowid = ?", ViolationHash(x.target, x.qt), x.id); err != nil {
			return err
		}
		// a copy of an old dismissal of the quote for this place
		if _, err := tx.Exec(`INSERT OR IGNORE INTO dismissals(eng, fid, rule, quote_hash, level, by_user, at, reason)
			SELECT eng, fid, rule, ?, level, by_user, at, reason FROM dismissals WHERE eng = ? AND fid = ? AND rule = ? AND quote_hash = ?`,
			ViolationHash(x.target, x.qt), x.eng, x.fid, x.rule, LegacyHash(x.qt)); err != nil {
			return err
		}
	}
	return nil
}
