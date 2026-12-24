package db

import (
	"reflect"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// moveOf is a move of acme/F-003 to beta/F-007, still open.
func moveOf() Move {
	return Move{FromEng: "acme", FromFid: "F-003", FromDir: "F-003-xss", ToEng: "beta", ToFid: "F-007", ToDir: "F-007-xss",
		By: "dora", At: "2026-12-24T10:00:00Z", Team: []string{"anna", "eve"}}
}

func putMove(t *testing.T, d *DB, m Move) {
	t.Helper()
	if err := d.TxFor(m.FromEng, func(tx *Tx) error {
		if err := tx.PutMove(m); err != nil || !m.Done {
			return err
		}
		return tx.EndMove(m.FromEng, m.FromFid)
	}); err != nil {
		t.Fatal(err)
	}
}

// The step adds a table and leaves its rows alone when it runs again.
func TestMigrateMoves(t *testing.T) {
	const name = "050-moves"
	if !slices.ContainsFunc(migrations, func(m migration) bool { return m.name == name }) {
		t.Fatalf("no migration %s", name)
	}
	d, _ := open(t)
	putMove(t, d, moveOf())
	for range 2 {
		rerun(t, d, name)
	}
	if l, err := d.OpenMoves(); err != nil || !reflect.DeepEqual(l, []Move{moveOf()}) {
		t.Fatalf("after the step ran again: %+v %v", l, err)
	}
}

func TestMoveRows(t *testing.T) {
	d, _ := open(t)
	moving := func(eng, fid string, want bool) {
		t.Helper()
		if is, err := d.Moving(eng, fid); err != nil || is != want {
			t.Fatalf("Moving(%s, %s) %v %v", eng, fid, is, err)
		}
	}
	moved := func(fid string, want bool) {
		t.Helper()
		if err := d.Tx(func(tx *Tx) error {
			is, err := tx.Moved("acme", fid)
			if is != want {
				t.Errorf("Moved(%s) %v", fid, is)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	stamps := map[string]bool{}
	stamp := func(what string) {
		t.Helper()
		s, err := d.MoveStamp()
		if err != nil || stamps[s] {
			t.Fatalf("%s: stamp %q seen before (%v)", what, s, err)
		}
		if again, _ := d.MoveStamp(); again != s {
			t.Fatalf("%s: stamp %q, then %q", what, s, again)
		}
		stamps[s] = true
	}
	stamp("empty")
	m := moveOf()
	moving("acme", "F-003", false)
	moved("F-003", false)
	putMove(t, d, m)
	stamp("open")
	moving("acme", "F-003", true)
	moving("beta", "F-007", false) // the new one is free
	moving("acme", "F-004", false)
	moved("F-003", true)
	if err := d.Tx(func(tx *Tx) error { return tx.PutMove(m) }); err == nil {
		t.Fatal("the same finding moves twice")
	}
	if l, err := d.MovesFrom("acme"); err != nil || len(l) != 0 {
		t.Fatalf("an open move is listed as done: %+v %v", l, err)
	}
	if err := d.Tx(func(tx *Tx) error { return tx.EndMove("acme", "F-003") }); err != nil {
		t.Fatal(err)
	}
	stamp("done")
	m.Done = true
	moving("acme", "F-003", false)
	moved("F-003", true)
	if got, ok, err := d.MoveFrom("acme", "F-003"); err != nil || !ok || !reflect.DeepEqual(got, m) {
		t.Fatalf("MoveFrom %+v %v %v", got, ok, err)
	}
	if _, ok, err := d.MoveFrom("beta", "F-007"); err != nil || ok {
		t.Fatalf("MoveFrom of the new one: %v %v", ok, err)
	}
	if l, err := d.MovesFrom("acme"); err != nil || len(l) != 1 {
		t.Fatalf("MovesFrom %+v %v", l, err)
	}
	if l, err := d.MovesTo("beta", "F-007"); err != nil || !reflect.DeepEqual(l, []Move{m}) {
		t.Fatalf("MovesTo %+v %v", l, err)
	}
	// one that is done is never taken back
	if err := d.Tx(func(tx *Tx) error { return tx.DropMove("acme", "F-003") }); err != nil {
		t.Fatal(err)
	}
	moved("F-003", true)

	// open ones in the order they began; no team is no name
	late, early := moveOf(), moveOf()
	late.FromFid, late.At, late.Team = "F-001", "2026-12-24T12:00:00Z", nil
	early.FromFid, early.At = "F-009", "2026-12-24T11:00:00Z"
	putMove(t, d, late)
	putMove(t, d, early)
	stamp("two more")
	if l, err := d.OpenMoves(); err != nil || !reflect.DeepEqual(l, []Move{early, late}) {
		t.Fatalf("OpenMoves %+v %v", l, err)
	}
	if err := d.Tx(func(tx *Tx) error { return tx.DropMove("acme", "F-009") }); err != nil {
		t.Fatal(err)
	}
	moved("F-009", false)
	stamp("one dropped")
}

// Neither number of a move is given out again, with no other row left.
func TestKnownMoved(t *testing.T) {
	d, _ := open(t)
	putMove(t, d, moveOf())
	for _, c := range []struct {
		eng, fid string
		want     bool
	}{{"acme", "F-003", true}, {"beta", "F-007", true}, {"acme", "F-007", false}, {"beta", "F-003", false}} {
		if k, err := d.Known(c.eng, c.fid); err != nil || k != c.want {
			t.Errorf("Known(%s, %s) %v %v", c.eng, c.fid, k, err)
		}
	}
	for eng, want := range map[string]string{"acme": "F-003", "beta": "F-007"} {
		if ids, err := d.KnownIDs(eng); err != nil || !slices.Equal(ids, []string{want}) {
			t.Errorf("KnownIDs(%s) %v %v", eng, ids, err)
		}
	}
	if engs, err := d.KnownEngagements(); err != nil || !slices.Equal(engs, []string{"acme", "beta"}) {
		t.Errorf("KnownEngagements %v %v", engs, err)
	}
}

// What a purge leaves of the moves of an engagement: none from it; one to it
// that is open goes too, for the finding is still where it was; one that is
// done keeps the old number taken and leads nowhere. A deletion and the sweep
// after it do the same.
func TestPurgeMoves(t *testing.T) {
	for what, purge := range map[string]func(*DB) error{
		"purge":  func(d *DB) error { return d.Tx(func(tx *Tx) error { return tx.Purge("beta") }) },
		"delete": func(d *DB) error { return d.DeleteEngagement(record("beta"), "") },
		"sweep": func(d *DB) error {
			if _, err := d.Exec(`INSERT INTO deleted_engagements(eng, type, source, starts, ends, findings, reported, deleted_at, deleted_by)
				VALUES ('beta', 'x', '', '', '', 0, 0, 'x', 'dora')`); err != nil {
				return err
			}
			return d.SweepDeleted()
		},
	} {
		t.Run(what, func(t *testing.T) {
			d, _ := open(t)
			from, open, done, other := moveOf(), moveOf(), moveOf(), moveOf()
			from.FromEng, from.ToEng, from.Done = "beta", "gamma", true
			open.FromFid = "F-004"
			done.Done = true
			other.FromFid, other.ToEng, other.Done = "F-005", "gamma", true
			for _, m := range []Move{from, open, done, other} {
				putMove(t, d, m)
			}
			if err := purge(d); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := d.MoveFrom("beta", "F-003"); ok || err != nil {
				t.Errorf("a move from it is left: %v", err)
			}
			if _, ok, err := d.MoveFrom("acme", "F-004"); ok || err != nil {
				t.Errorf("an open move to it is left: %v", err)
			}
			done.ToEng, done.ToFid, done.ToDir = "", "", ""
			if m, ok, err := d.MoveFrom("acme", "F-003"); err != nil || !ok || !reflect.DeepEqual(m, done) {
				t.Errorf("a finished move to it: %+v %v %v", m, ok, err)
			}
			if m, _, err := d.MoveFrom("acme", "F-005"); err != nil || !reflect.DeepEqual(m, other) {
				t.Errorf("a move of others: %+v %v", m, err)
			}
			if k, err := d.Known("acme", "F-003"); err != nil || !k {
				t.Errorf("the old number is free: %v", err)
			}
			if engs, err := d.KnownEngagements(); err != nil || !slices.Equal(engs, []string{"acme", "gamma"}) {
				t.Errorf("KnownEngagements %v %v", engs, err)
			}
		})
	}
}

// Who moved a finding stays, as who dismissed a result does.
func TestDeleteUserKeepsMoves(t *testing.T) {
	d, _ := open(t)
	for _, u := range []string{"ann", "dora"} {
		if err := d.AddUser(config.User{Username: u, Role: "director", IsAdmin: true}); err != nil {
			t.Fatal(err)
		}
	}
	putMove(t, d, moveOf())
	if _, err := d.DeleteUserReport("dora"); err != nil {
		t.Fatal(err)
	}
	if m, ok, err := d.MoveFrom("acme", "F-003"); err != nil || !ok || m.By != "dora" {
		t.Fatalf("%+v %v %v", m, ok, err)
	}
}
