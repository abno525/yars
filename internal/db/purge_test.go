package db

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

// keptTables have the column eng, and their rows stay when the engagement is
// deleted: the spend limit counts the AI usage, a change counter must not
// start again, and the record is what the deletion leaves.
var keptTables = []string{"ai_usage", "changes_eng", "deleted_engagements"}

// engLists are the columns that hold a list of engagement IDs. A deleted ID
// stays in them: an empty list of a token means every engagement.
var engLists = []string{"tokens.engagements", "webhooks.engs", "webhooks.all_engs"}

// movedEngs are the columns with an engagement that purgeSQL has statements of
// its own for (TestPurgeMoves).
var movedEngs = []string{"moves.from_eng", "moves.to_eng"}

// column of a table, as pragma_table_info has it, with the table it points
// at.
type tableCol struct {
	name, typ, ref string
	notNull        bool
	dflt           sql.NullString
	pk             int
}

func tableCols(t *testing.T, d *DB, table string) []tableCol {
	t.Helper()
	rows, err := d.Query(`SELECT c.name, c.type, c."notnull", c.dflt_value, c.pk,
		COALESCE((SELECT f."table" FROM pragma_foreign_key_list(?1) f WHERE f."from" = c.name), '') FROM pragma_table_info(?1) c`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []tableCol
	for rows.Next() {
		var c tableCol
		if err := rows.Scan(&c.name, &c.typ, &c.notNull, &c.dflt, &c.pk, &c.ref); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func tableNames(t *testing.T, d *DB) []string {
	t.Helper()
	names, err := column(d, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func hasEng(cols []tableCol) bool {
	return slices.ContainsFunc(cols, func(c tableCol) bool { return c.name == "eng" })
}

// Every table with an engagement in it is deleted with the engagement, or
// kept on purpose. A migration that adds a table fails here until somebody
// decides.
func TestPurgeCoversEveryTable(t *testing.T) {
	d, _ := open(t)
	for _, table := range tableNames(t, d) {
		cols := tableCols(t, d, table)
		purged, kept := slices.Contains(purgeTables, table), slices.Contains(keptTables, table)
		switch has := hasEng(cols); {
		case has && !purged && !kept:
			t.Errorf("table %s has a column eng: add it to purgeTables, or to keptTables here", table)
		case purged && kept:
			t.Errorf("table %s is in both lists", table)
		case !has && (purged || kept):
			t.Errorf("table %s has no column eng", table)
		}
		for _, c := range cols {
			// another name for the same thing
			if c.name != "eng" && (strings.HasPrefix(strings.TrimPrefix(c.name, "all_"), "eng") || strings.HasSuffix(c.name, "_eng")) &&
				!slices.Contains(engLists, table+"."+c.name) && !slices.Contains(movedEngs, table+"."+c.name) {
				t.Errorf("column %s.%s: is it an engagement? Purge knows the column eng only", table, c.name)
			}
			// a row that hangs on a purged one goes with it
			if slices.Contains(purgeTables, c.ref) {
				var action string
				if err := d.QueryRow(`SELECT on_delete FROM pragma_foreign_key_list(?) WHERE "from" = ?`, table, c.name).Scan(&action); err != nil || action != "CASCADE" {
					t.Errorf("table %s points at %s and does not go with it: %q %v", table, c.ref, action, err)
				}
			}
		}
	}
	for _, table := range slices.Concat(purgeTables, keptTables) {
		if !slices.Contains(tableNames(t, d), table) {
			t.Errorf("no table %s", table)
		}
	}
}

// engRow adds a row of eng to a table that has the column eng: each column
// that needs a value gets one, with text in it.
func engRow(t *testing.T, d *DB, table, eng, text string) {
	t.Helper()
	var names, marks []string
	var args []any
	cols := tableCols(t, d, table)
	keys := 0
	for _, c := range cols {
		keys += min(c.pk, 1)
	}
	for i, c := range cols {
		var v any
		switch {
		case c.name == "eng":
			v = eng
		case c.ref == "users":
			v = "bob"
		case c.typ == "INTEGER" && c.pk > 0 && keys == 1:
			continue // SQLite numbers it
		case c.typ == "INTEGER":
			v = i
		default:
			v = text + "-" + eng + "-" + c.name
		}
		names, marks, args = append(names, c.name), append(marks, "?"), append(args, v)
	}
	if _, err := d.Exec("INSERT OR REPLACE INTO "+table+"("+strings.Join(names, ", ")+") VALUES ("+strings.Join(marks, ", ")+")", args...); err != nil {
		t.Fatalf("a row of %s in %s: %v", eng, table, err)
	}
}

// fillEng gives eng a row in every table that has the column eng, a check
// result and step, an asset of a scan issue, a journal row and a delivery to
// webhook hook. text is in each but those of keptTables.
func fillEng(t *testing.T, d *DB, hook int64, eng, text string) {
	t.Helper()
	for _, table := range tableNames(t, d) {
		switch {
		case table == "deleted_engagements" || !hasEng(tableCols(t, d, table)):
		case slices.Contains(keptTables, table):
			engRow(t, d, table, eng, "kept")
		default:
			engRow(t, d, table, eng, text)
		}
	}
	for _, q := range []string{
		"INSERT INTO check_results(run_id, rule, level, message, target) SELECT id, 'r', 'error', ?1, 'title' FROM check_runs WHERE eng = ?2",
		"INSERT INTO check_steps(run_id, pos, rule, state, message) SELECT id, 1, 'r', 'done', ?1 FROM check_runs WHERE eng = ?2",
		"INSERT INTO scan_assets(issue, host, url, port, note, import) SELECT id, ?1, '', '', ?1, import FROM scan_issues WHERE eng = ?2",
	} {
		if _, err := d.Exec(q, text, eng); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.PutIntent(Intent{Eng: eng, Fid: "F-001", Kind: IntentCarry, Old: text, New: "n"}); err != nil {
		t.Fatal(err)
	}
	deliver(t, d, hook, "chat.posted", fmt.Sprintf(`{"engagement":%q,"message":{"text":%q}}`, eng, text))
}

func deliver(t *testing.T, d *DB, hook int64, event, payload string) int64 {
	t.Helper()
	id, err := d.EnqueueDelivery(hook, event, payload, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// purgeDB is a database with the account bob and a webhook.
func purgeDB(t *testing.T) (*DB, string, int64) {
	t.Helper()
	d, p := open(t)
	if err := d.AddUser(config.User{Username: "bob", Role: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	hook, err := d.AddWebhook(Webhook{URL: "https://x.example", SecretEnc: "s", Enabled: true, AllEngs: true})
	if err != nil {
		t.Fatal(err)
	}
	return d, p, hook
}

// rowsOf is where rows of eng are, as table and count, without keptTables.
func rowsOf(t *testing.T, d *DB, eng string) map[string]int {
	t.Helper()
	out := map[string]int{}
	add := func(name, q string, args ...any) {
		var n int
		if err := d.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(name, err)
		}
		if n > 0 {
			out[name] = n
		}
	}
	for _, table := range tableNames(t, d) {
		if !slices.Contains(keptTables, table) && hasEng(tableCols(t, d, table)) {
			add(table, "SELECT count(*) FROM "+table+" WHERE eng = ?", eng)
		}
	}
	add("webhook_deliveries", "SELECT count(*) FROM webhook_deliveries WHERE instr(payload, ?) > 0", `"engagement":"`+eng+`"`)
	add("server_settings", "SELECT count(*) FROM server_settings WHERE instr(key, ?) = 1", "intent:"+eng+"/")
	return out
}

// Purge takes every row of an engagement, in every table there is, and none
// of another: "_" is a letter of an ID and no wildcard.
func TestPurgeTakesEveryRow(t *testing.T) {
	d, _, hook := purgeDB(t)
	others := []string{"acme", "acmex2", "acme_22"}
	for _, eng := range append([]string{"acme_2"}, others...) {
		fillEng(t, d, hook, eng, "text")
	}
	broken := deliver(t, d, hook, "chat.posted", `{"engagement": "acme_2"`)
	ping := deliver(t, d, hook, "ping", `{"event":"ping"}`)
	gone := deliver(t, d, hook, deletedEvent, `{"engagement": "acme_2"}`)
	if err := d.SetSetting("intent:broken", "x"); err != nil {
		t.Fatal(err)
	}
	whole := rowsOf(t, d, "acme_2")
	if len(whole) != len(purgeTables)+2 {
		t.Fatalf("the engagement has rows in %v", whole)
	}
	results, steps, assets := count(t, d, "check_results"), count(t, d, "check_steps"), count(t, d, "scan_assets")

	if err := d.Tx(func(tx *Tx) error { return tx.Purge("acme_2") }); err != nil {
		t.Fatal(err)
	}
	if left := rowsOf(t, d, "acme_2"); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	if r, s := count(t, d, "check_results"), count(t, d, "check_steps"); r != results-1 || s != steps-1 {
		t.Errorf("%d results and %d steps left of %d and %d", r, s, results, steps)
	}
	if n := count(t, d, "scan_assets"); assets != 4 || n != assets-1 {
		t.Errorf("%d assets of scan issues left of %d", n, assets)
	}
	for _, eng := range others {
		if left := rowsOf(t, d, eng); len(left) != len(whole) {
			t.Errorf("%s has rows in %v only", eng, left)
		}
	}
	for _, id := range []int64{broken, ping, gone} {
		if _, err := d.Delivery(id); err != nil {
			t.Errorf("delivery %d: %v", id, err)
		}
	}
	if v, _ := d.Setting("intent:broken"); v != "x" {
		t.Error("a journal row without an engagement is gone")
	}
	for _, table := range []string{"ai_usage", "changes_eng"} {
		var n int
		if err := d.QueryRow("SELECT count(*) FROM " + table + " WHERE eng = 'acme_2'").Scan(&n); err != nil || n != 1 {
			t.Errorf("%s: %d rows %v", table, n, err)
		}
	}
}

// The number of a purged check run or delivery is not given out again: a check
// or a send that is still at work writes its end by the number alone.
func TestPurgedNumbersAreNotUsedAgain(t *testing.T) {
	d, _, hook := purgeDB(t)
	start := func(eng string) int64 {
		t.Helper()
		id, err := d.StartRun(eng, "F-001", "h", "bob", "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	send := func(eng string) int64 {
		t.Helper()
		return deliver(t, d, hook, "chat.posted", fmt.Sprintf(`{"engagement":%q}`, eng))
	}
	purge := func(eng string) func() error {
		return func() error { return d.Tx(func(tx *Tx) error { return tx.Purge(eng) }) }
	}
	if r, x := start("beta"), send("beta"); r != 1 || x != 1 {
		t.Fatalf("the first run is %d, the first delivery %d", r, x)
	}
	run, sent := start("acme"), send("acme")
	for _, step := range []struct {
		what string
		do   func() error
	}{
		// at the second one the newest number left is lower than the one
		// given out last
		{"two purges", func() error { return errors.Join(purge("acme")(), purge("beta")()) }},
		{"a deletion", func() error { return d.DeleteEngagement(record("gamma"), "") }},
		{"a sweep", func() error {
			// as rows that came late
			for _, q := range []string{
				"UPDATE check_runs SET eng = 'gamma'",
				`UPDATE webhook_deliveries SET payload = '{"engagement":"gamma"}'`,
			} {
				if _, err := d.Exec(q); err != nil {
					return err
				}
			}
			return d.SweepDeleted()
		}},
	} {
		if err := step.do(); err != nil {
			t.Fatal(step.what, err)
		}
		r, x := start("other"), send("other")
		if r <= run || x <= sent {
			t.Errorf("after %s: run %d after %d, delivery %d after %d", step.what, r, run, x, sent)
		}
		run, sent = r, x
	}
	if n := count(t, d, "check_runs"); n != 1 {
		t.Errorf("%d runs left", n)
	}
}

// The daily run deletes the answers kept for idempotency keys after KeyTTL,
// whatever the retention says: one can quote a finding.
func TestPruneDropsOldKeys(t *testing.T) {
	d, _ := open(t)
	if err := d.AddUser(config.User{Username: "bob", Role: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddToken("bob", "h"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for key, age := range map[string]time.Duration{"old": 25 * time.Hour, "new": time.Hour} {
		if _, err := d.Exec("INSERT INTO mcp_keys(token, key, tool, args, created) SELECT id, ?, 't', 'a', ? FROM tokens", key, at(now.Add(-age))); err != nil {
			t.Fatal(err)
		}
	}
	if p, err := d.Prune(now, Retention{}); err != nil || p != (Pruned{}) {
		t.Fatalf("pruned %+v %v", p, err)
	}
	if keys, err := column(d, "SELECT key FROM mcp_keys"); err != nil || !slices.Equal(keys, []string{"new"}) {
		t.Fatalf("keys left %v %v", keys, err)
	}
}
