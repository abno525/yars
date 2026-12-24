package chat

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func msg(id, user, text string) Message {
	return Message{ID: id, User: user, Text: text, TS: time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC)}
}

// Resolving a resolved thread is refused: it would succeed again and add a
// message that changes nothing.
func TestValidateResolveTwice(t *testing.T) {
	root := msg("t1", "alice", "is this right?")
	if err := Validate([]Message{root}, Message{ID: "r1", Resolves: "t1"}); err != nil {
		t.Fatal(err)
	}
	resolved := []Message{root, {ID: "r1", User: "bob", Resolves: "t1"}}
	if err := Validate(resolved, Message{ID: "r2", Resolves: "t1"}); err == nil || err.Error() != "thread already resolved" {
		t.Fatalf("resolve twice: %v", err)
	}
	if err := Validate(resolved, Message{ID: "o1", Reopens: "t1"}); err != nil {
		t.Fatal(err)
	}
}

// Reopening an open thread is refused too: it would write a marker that
// changes nothing, and tell of it.
func TestValidateReopenOpen(t *testing.T) {
	root := msg("t1", "alice", "is this right?")
	resolve := Message{ID: "r1", User: "bob", Resolves: "t1"}
	reply := msg("p1", "alice", "no")
	reply.Reply = "t1"
	reopen := Message{ID: "o1", User: "alice", Reopens: "t1"}
	for _, c := range []struct {
		name string
		msgs []Message
		open bool
	}{
		{"never resolved", []Message{root}, true},
		{"resolved", []Message{root, resolve}, false},
		{"opened by a reply", []Message{root, resolve, reply}, true},
		{"resolved again after a reply", []Message{root, resolve, reply, {ID: "r2", User: "bob", Resolves: "t1"}}, false},
		{"reopened before", []Message{root, resolve, reopen}, true},
	} {
		err := Validate(c.msgs, Message{ID: "o2", Reopens: "t1"})
		if c.open && (err == nil || err.Error() != "thread is not resolved") || !c.open && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	m := msg("a1", "alice", "hello\nworld")
	m.Section = "Impact"
	b, err := Line(m)
	if err != nil || !strings.HasSuffix(string(b), "}\n") || strings.Count(string(b), "\n") != 1 {
		t.Fatalf("line %q %v", b, err)
	}
	got := Parse(b)
	if len(got) != 1 || !reflect.DeepEqual(got[0], m) {
		t.Fatalf("got %+v", got)
	}
	if a, b := NewID(), NewID(); len(a) != 12 || a == b {
		t.Fatal("bad ids")
	}
}

func TestParseSkipsBadLines(t *testing.T) {
	a, _ := Line(msg("a1", "alice", "one"))
	b, _ := Line(msg("b2", "bob", "two"))
	in := string(a) + "{not json\n\n" + `{"id":"","text":"no id"}` + "\n" + string(b)
	got := Parse([]byte(in))
	if len(got) != 2 || got[0].ID != "a1" || got[1].ID != "b2" {
		t.Fatalf("got %+v", got)
	}
}

func TestTimelineThreads(t *testing.T) {
	ev := msg("e1", "bob", "needs PoC")
	ev.Event = "return"
	r1 := msg("r1", "bob", "reply")
	r1.Reply = "t1"
	r2 := msg("r2", "alice", "done")
	r2.Reply = "t1"
	res := msg("x1", "bob", "")
	res.Resolves = "t1"
	reo := msg("x2", "alice", "")
	reo.Reopens = "t1"
	res2 := msg("x3", "bob", "")
	res2.Resolves = "t2"
	orphan := msg("o1", "bob", "lost")
	orphan.Reply = "nope"
	msgs := []Message{msg("t1", "alice", "first"), ev, r1, r2, res, reo, msg("t2", "bob", "second"), res2, orphan}
	tl := Timeline(msgs)
	if len(tl) != 3 || tl[0].Thread == nil || tl[1].Event == nil || tl[2].Thread == nil {
		t.Fatalf("timeline %+v", tl)
	}
	t1, t2 := tl[0].Thread, tl[2].Thread
	if len(t1.Replies) != 2 || t1.Resolved {
		t.Fatalf("t1 %+v", t1)
	}
	if !t2.Resolved || t2.ResolvedBy != "bob" {
		t.Fatalf("t2 %+v", t2)
	}
}

// A person's reply to a resolved thread opens it again: the reply is a
// question or an objection nobody would see on a resolved thread. A reply
// and then a resolve (how a dismissal is written) ends resolved; a reply by
// the AI changes nothing.
func TestReplyReopensThread(t *testing.T) {
	root := msg("t1", "alice", "is this right?")
	res := msg("x1", "bob", "")
	res.Resolves = "t1"
	rep := msg("r1", "carol", "no: see the PoC")
	rep.Reply = "t1"
	res2 := msg("x2", "bob", "")
	res2.Resolves = "t1"
	ai := msg("r2", "alice", "Fixed.")
	ai.Reply, ai.Kind = "t1", KindAI
	for _, c := range []struct {
		name     string
		msgs     []Message
		resolved bool
		open     int
	}{
		{"root, resolve, reply", []Message{root, res, rep}, false, 1},
		{"root, reply, resolve", []Message{root, rep, res}, true, 0},
		{"root, resolve, reply, resolve", []Message{root, res, rep, res2}, true, 0},
		{"root, resolve, AI reply", []Message{root, res, ai}, true, 0},
	} {
		th := Timeline(c.msgs)[0].Thread
		if th.Resolved != c.resolved || (th.ResolvedBy != "") != c.resolved {
			t.Errorf("%s: resolved %v by %q", c.name, th.Resolved, th.ResolvedBy)
		}
		if n, _ := OpenCount(c.msgs); n != c.open {
			t.Errorf("%s: %d open", c.name, n)
		}
	}
	// after the reply the thread can be resolved again
	if err := Validate([]Message{root, res, rep}, Message{ID: "x3", Resolves: "t1"}); err != nil {
		t.Fatalf("resolve after the reply: %v", err)
	}
}

// A check's thread is people's once one of them answers it; what the AI wrote
// for somebody is no answer.
func TestThreadByPeople(t *testing.T) {
	own, check := msg("t1", "alice", "is this right?"), msg("c1", "alice", "a rule")
	check.Kind = KindCheck
	ai, answer := msg("r1", "alice", "Fixed."), msg("r2", "bob", "this is meant")
	ai.Reply, ai.Kind, answer.Reply = "c1", KindAI, "c1"
	for _, c := range []struct {
		name string
		msgs []Message
		want bool
	}{
		{"a person's", []Message{own}, true},
		{"a check's", []Message{check}, false},
		{"a check's, the AI answered", []Message{check, ai}, false},
		{"a check's, a person answered", []Message{check, ai, answer}, true},
	} {
		if got := Timeline(c.msgs)[0].Thread.ByPeople(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestOpenCount(t *testing.T) {
	a := msg("t1", "alice", "x")
	a.Section = "Impact"
	b := msg("t2", "alice", "y")
	c := msg("t3", "alice", "z")
	c.Section = "Impact"
	res := msg("x", "bob", "")
	res.Resolves = "t3"
	total, by := OpenCount([]Message{a, b, c, res})
	if total != 2 || by["Impact"] != 1 || by[""] != 1 {
		t.Fatalf("total %d by %v", total, by)
	}
}

func TestValidate(t *testing.T) {
	root := msg("t1", "alice", "root")
	rep := msg("r1", "bob", "reply")
	rep.Reply = "t1"
	ev := msg("e1", "bob", "x")
	ev.Event = "submit"
	existing := []Message{root, rep, ev}

	bad := []Message{
		msg("n", "a", "   "),
		msg("n", "a", strings.Repeat("x", 10001)),
		{Text: "x", Reply: "r1"},
		{Text: "x", Reply: "e1"},
		{Resolves: "zz"},
		{Text: "x", Reply: "t1", Resolves: "t1"},
		{Reopens: "t1"},
	}
	for i, m := range bad {
		if Validate(existing, m) == nil {
			t.Errorf("case %d accepted: %+v", i, m)
		}
	}
	ok := []Message{{Text: "new"}, {Text: "r", Reply: "t1"}, {Resolves: "t1"}}
	for i, m := range ok {
		if err := Validate(existing, m); err != nil {
			t.Errorf("ok case %d: %v", i, err)
		}
	}
}
