package db

import (
	"reflect"
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
)

// dropWithdrawType makes d a database from before the types of a withdrawal.
func dropWithdrawType(t *testing.T, d *DB) {
	t.Helper()
	for _, c := range []string{"withdrawn_type", "withdrawn_dup"} {
		if _, err := d.Exec("ALTER TABLE finding_state DROP COLUMN " + c); err != nil {
			t.Fatal(err)
		}
	}
}

// A finding withdrawn before types keeps who and why and has no type. The
// step can run again on a database that has the columns.
func TestMigrateWithdrawTypeAddsColumns(t *testing.T) {
	d := openTest(t)
	want := State{Status: "withdrawn", WithdrawnBy: "dora", WithdrawnReason: "out of scope"}
	if err := d.Tx(func(tx *Tx) error { return tx.PutState("acme", "F-001", want) }); err != nil {
		t.Fatal(err)
	}
	dropWithdrawType(t, d)
	for range 2 {
		rerun(t, d, "041-withdraw-type")
		if got, err := d.State("acme", "F-001"); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("after the upgrade %+v %v", got, err)
		}
	}
}

// The upgrade marks the source of a merge as a duplicate of its target, and
// nothing else: not a reason somebody typed, and no finding of an archived
// engagement.
func TestMigrateWithdrawTypeBackfillsMergeOnly(t *testing.T) {
	d := openTest(t)
	type row struct {
		eng, fid, status, reason string
		merged                   string // the finding with the merge event ("" = none)
		dup                      string // the target the upgrade stores ("" = no type)
	}
	rows := []row{
		{"acme", "F-001", "withdrawn", "merged into F-002", "F-002", "F-002"},
		{"acme", "F-002", "draft", "", "", ""},
		{"acme", "F-003", "withdrawn", "merged into F-002", "", ""},            // typed by hand
		{"acme", "F-004", "withdrawn", "merged into F-002 today", "F-002", ""}, // not the merge's text
		{"acme", "F-005", "draft", "merged into F-002", "F-002", ""},           // restored since
		{"acme", "F-006", "withdrawn", "merged into F-006", "F-006", ""},       // itself
		{"acme", "F-007", "withdrawn", "Merged into F-002", "F-002", ""},       // not the merge's text
		{"beta", "F-001", "withdrawn", "merged into F-002", "", ""},            // the event is acme's
		{"old", "F-001", "withdrawn", "merged into F-002", "F-002", ""},        // archived
		{"again", "F-001", "withdrawn", "merged into F-002", "F-002", "F-002"}, // archived and reopened
	}
	for _, r := range rows {
		err := d.Tx(func(tx *Tx) error {
			st := State{Status: r.status, WithdrawnReason: r.reason}
			if r.reason != "" {
				st.WithdrawnBy = "dora"
			}
			if err := tx.PutState(r.eng, r.fid, st); err != nil {
				return err
			}
			if r.merged == "" {
				return nil
			}
			return tx.AddMessage(r.eng, r.merged, chat.Message{ID: chat.NewID(), TS: time.Now(), User: "dora", Event: "merge", Text: r.fid})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, eng := range []string{"old", "again"} {
		if err := d.Archive(eng, "dora"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Unarchive("again"); err != nil {
		t.Fatal(err)
	}
	dropWithdrawType(t, d)
	for run := range 2 {
		rerun(t, d, "041-withdraw-type")
		for _, r := range rows {
			st, err := d.State(r.eng, r.fid)
			if err != nil {
				t.Fatal(err)
			}
			typ := ""
			if r.dup != "" {
				typ = "duplicate"
			}
			if st.WithdrawnType != typ || st.WithdrawnDup != r.dup || st.Status != r.status || st.WithdrawnReason != r.reason {
				t.Errorf("run %d: %s/%s: %+v, want type %q of %q", run+1, r.eng, r.fid, st, typ, r.dup)
			}
		}
	}
}
