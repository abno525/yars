package db

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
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

// purgesOfBeta are the ways the rows of engagement beta go.
var purgesOfBeta = map[string]func(*DB) error{
	"purge":  func(d *DB) error { return d.Tx(func(tx *Tx) error { return tx.Purge("beta") }) },
	"delete": func(d *DB) error { return d.DeleteEngagement(record("beta"), "") },
	"sweep": func(d *DB) error {
		if _, err := d.Exec(`INSERT INTO deleted_engagements(eng, type, source, starts, ends, findings, reported, deleted_at, deleted_by)
			VALUES ('beta', 'x', '', '', '', 0, 0, 'x', 'dora')`); err != nil {
			return err
		}
		return d.SweepDeleted()
	},
}

// A finding that was moved on from the engagement that goes: the move that
// brought it there leads to where the finding went next, over as many steps as
// it took there. Rows changed by hand that lead in a circle lead nowhere.
func TestPurgeLinksMoves(t *testing.T) {
	step := func(from, fid, to, tofid string) Move {
		return Move{FromEng: from, FromFid: fid, FromDir: fid + "-a", ToEng: to, ToFid: tofid, ToDir: tofid + "-b", By: "dora", At: "2026-12-24T10:00:00Z", Done: true}
	}
	for what, purge := range purgesOfBeta {
		t.Run(what, func(t *testing.T) {
			d, _ := open(t)
			for _, m := range []Move{
				step("acme", "F-001", "beta", "F-001"), step("beta", "F-001", "gamma", "F-004"), // on
				step("acme", "F-002", "beta", "F-002"), step("beta", "F-002", "acme", "F-009"), // back
				step("acme", "F-003", "beta", "F-003"), step("beta", "F-003", "beta", "F-005"), step("beta", "F-005", "gamma", "F-006"),
				step("acme", "F-004", "beta", "F-006"), step("beta", "F-006", "beta", "F-007"), step("beta", "F-007", "beta", "F-006"),
				step("acme", "F-005", "beta", "F-008"), step("beta", "F-008", "", ""), // gone with another engagement
			} {
				putMove(t, d, m)
			}
			if err := purge(d); err != nil {
				t.Fatal(err)
			}
			for fid, want := range map[string]string{"F-001": "gamma/F-004", "F-002": "acme/F-009", "F-003": "gamma/F-006", "F-004": "/", "F-005": "/"} {
				m, ok, err := d.MoveFrom("acme", fid)
				if err != nil || !ok || !m.Done || m.ToEng+"/"+m.ToFid != want || m.FromDir != fid+"-a" || want != "/" && m.ToDir != m.ToFid+"-b" {
					t.Errorf("%s: %+v %v %v, want it to lead to %s", fid, m, ok, err, want)
				}
			}
			if l, err := d.MovesFrom("beta"); err != nil || len(l) != 0 {
				t.Errorf("moves from it are left: %+v %v", l, err)
			}
		})
	}
}

// What a purge leaves of the moves of an engagement: none from it; one to it
// that is open goes too, for the finding is still where it was; one that is
// done keeps the old number taken and leads nowhere. A deletion and the sweep
// after it do the same.
func TestPurgeMoves(t *testing.T) {
	for what, purge := range purgesOfBeta {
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

// talkOf gives acme/F-003 every kind of chat row and notice there is, between
// others of acme/F-004 and beta/F-001 that must stay.
func talkOf(t *testing.T) *DB {
	t.Helper()
	d, _ := open(t)
	for _, u := range []string{"anna", "bob"} {
		if err := d.AddUser(config.User{Username: u, Role: "pentester"}); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	add := func(eng, fid string, m chat.Message) {
		t.Helper()
		at = at.Add(time.Minute)
		m.TS = at
		if err := d.TxFor(eng, func(tx *Tx) error { return tx.AddMessage(eng, fid, m) }); err != nil {
			t.Fatal(m.ID, err)
		}
	}
	add("acme", "F-003", chat.Message{ID: "ev1", User: "anna", Event: "submit"})
	add("acme", "F-003", chat.Message{ID: "a", User: "bob", Text: "which header?", Section: "Impact", Token: 4})
	add("beta", "F-001", chat.Message{ID: "x", User: "bob", Text: "of beta"})
	add("acme", "F-003", chat.Message{ID: "c1", User: "anna", Kind: chat.KindCheck, Text: "a rule"})
	add("acme", "F-003", chat.Message{ID: "a1", User: "anna", Reply: "a", Text: "the first"})
	add("acme", "F-003", chat.Message{ID: "a2", User: "bob", Resolves: "a"})
	add("acme", "F-003", chat.Message{ID: "c2", User: "anna", Kind: chat.KindCheck, Text: "another rule", Section: "Details"})
	add("acme", "F-003", chat.Message{ID: "a3", User: "bob", Reopens: "a"})
	add("acme", "F-004", chat.Message{ID: "y", User: "bob", Text: "of F-004"})
	add("acme", "F-003", chat.Message{ID: "c1a", User: "anna", Kind: chat.KindAI, Reply: "c1", Text: "I changed it"})
	add("acme", "F-003", chat.Message{ID: "c2a", User: "anna", Reply: "c2", Text: "this is meant"})
	add("acme", "F-003", chat.Message{ID: "ev2", User: "bob", Event: "return", Text: "no proof"})
	add("acme", "F-003", chat.Message{ID: "b", User: "anna", Text: "gone soon"})
	if err := d.TxFor("acme", func(tx *Tx) error {
		if ok, err := tx.EditMessage("acme", "F-003", "a", "which header exactly?", at); err != nil || !ok {
			t.Errorf("edit: %v %v", ok, err)
		}
		ok, err := tx.DeleteMessage("acme", "F-003", "b", "anna", at)
		if !ok {
			t.Error("not deleted")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, h := range [][2]string{{"bob", "a"}, {"anna", "c1"}} {
		if err := d.SetChatHidden(h[0], "acme", "F-003", h[1], true); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []Notification{
		{User: "anna", Event: "thread", Eng: "acme", Fid: "F-003", Dir: "F-003-xss", Thread: "a"},
		{User: "anna", Event: "returned", Eng: "acme", Fid: "F-003", Dir: "F-003-xss"},
		{User: "anna", Event: "thread", Eng: "acme", Fid: "F-004", Dir: "F-004-x", Thread: "y"},
	} {
		if _, err := d.AddNotification(n); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// rowsText is every row of the tables a talk is in, in order.
func rowsText(t *testing.T, d *DB) string {
	t.Helper()
	var out []string
	for _, q := range []string{
		"SELECT 'chat ' || eng || ' ' || fid || ' ' || seq || ' ' || id || ' ' || ts || ' ' || username || ' ' || text || ' ' || section || ' ' || reply || ' ' || resolves || ' ' || reopens || ' ' || event || ' ' || kind || ' ' || rev || ' ' || edited || ' ' || deleted || ' ' || token FROM chat ORDER BY seq",
		"SELECT 'edit ' || eng || ' ' || fid || ' ' || msg || ' ' || text FROM chat_edits ORDER BY id",
		"SELECT 'hidden ' || username || ' ' || eng || ' ' || fid || ' ' || thread_id FROM chat_hidden ORDER BY username, eng, fid, thread_id",
		"SELECT 'note ' || username || ' ' || eng || ' ' || fid || ' ' || dir || ' ' || event || ' ' || thread FROM notifications ORDER BY id",
	} {
		l, err := column(d, q)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, l...)
	}
	return strings.Join(out, "\n")
}

func idsOf(t *testing.T, d *DB, eng, fid string) string {
	t.Helper()
	msgs, err := d.Messages(eng, fid)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range msgs {
		ids = append(ids, m.ID)
	}
	return strings.Join(ids, " ")
}

// What people wrote goes with the finding, in its order and on its sections;
// what the workflow and a check wrote stays. Doing it twice changes nothing
// more.
func TestMoveTalk(t *testing.T) {
	d := talkOf(t)
	m := moveOf()
	before, err := d.Messages("acme", "F-003")
	if err != nil {
		t.Fatal(err)
	}
	acme, _ := d.SeqFor("acme")
	beta, _ := d.SeqFor("beta")
	var first string
	for i := range 2 {
		if err := d.Tx(func(tx *Tx) error { return tx.MoveTalk(m) }); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = rowsText(t, d)
		} else if again := rowsText(t, d); again != first {
			t.Errorf("a second call changed\n%s\nto\n%s", first, again)
		}
	}
	if got := idsOf(t, d, "beta", "F-007"); got != "a a1 a2 c2 a3 c2a b" {
		t.Errorf("moved: %s", got)
	}
	if got := idsOf(t, d, "acme", "F-003"); got != "ev1 c1 c1a ev2" {
		t.Errorf("stayed: %s", got)
	}
	if a, x := idsOf(t, d, "acme", "F-004"), idsOf(t, d, "beta", "F-001"); a != "y" || x != "x" {
		t.Errorf("others: %s, %s", a, x)
	}
	after, err := d.Messages("beta", "F-007")
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range after {
		if !slices.ContainsFunc(before, func(b chat.Message) bool { return reflect.DeepEqual(b, msg) }) {
			t.Errorf("message %s was changed: %+v", msg.ID, msg)
		}
	}
	if e, err := d.ChatEdits("beta", "F-007", "a"); err != nil || !slices.Equal(e, []string{"which header?"}) {
		t.Errorf("the earlier text: %v %v", e, err)
	}
	if h, _ := d.ChatHidden("bob", "beta", "F-007"); !h["a"] {
		t.Error("the thread bob hid is shown")
	}
	if h, _ := d.ChatHidden("anna", "acme", "F-003"); !h["c1"] {
		t.Error("the check's thread anna hid is shown")
	}
	notes, err := d.Notifications("anna", 10)
	if err != nil || len(notes) != 3 {
		t.Fatal(notes, err)
	}
	if n := notes[2]; n.Eng != "beta" || n.Fid != "F-007" || n.Dir != "F-007-xss" || n.Read {
		t.Errorf("the thread's notice: %+v", n)
	}
	if n := notes[1]; n.Eng != "acme" || n.Fid != "F-003" || !n.Read {
		t.Errorf("the return's notice: %+v", n)
	}
	if n := notes[0]; n.Eng != "acme" || n.Read {
		t.Errorf("the notice of F-004: %+v", n)
	}
	if s, _ := d.SeqFor("acme"); s <= acme {
		t.Error("acme is not marked changed")
	}
	if s, _ := d.SeqFor("beta"); s <= beta {
		t.Error("beta is not marked changed")
	}
}

// There and back is what was there, without the event of the move.
func TestTakeBackTalk(t *testing.T) {
	d := talkOf(t)
	m := moveOf()
	before := rowsText(t, d)
	if err := d.Tx(func(tx *Tx) error {
		if err := tx.MoveTalk(m); err != nil {
			return err
		}
		return tx.AddMessage("beta", "F-007", chat.Message{ID: "mv", TS: time.Unix(9, 0), User: "dora", Event: "move"})
	}); err != nil {
		t.Fatal(err)
	}
	if rowsText(t, d) == before {
		t.Fatal("nothing moved")
	}
	for range 2 {
		if err := d.Tx(func(tx *Tx) error { return tx.TakeBackTalk(m, "move") }); err != nil {
			t.Fatal(err)
		}
		if after := rowsText(t, d); after != before {
			t.Fatalf("was\n%s\nis\n%s", before, after)
		}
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
