package notify

import (
	"log/slog"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// heldMailer holds each mail until the test releases it, and says when one
// is being sent.
type heldMailer struct {
	started chan string
	release chan struct{}
	mu      sync.Mutex
	sent    []mail
}

func (h *heldMailer) Send(to, subject, body string) error {
	h.started <- subject
	<-h.release
	h.mu.Lock()
	h.sent = append(h.sent, mail{to, subject, body})
	h.mu.Unlock()
	return nil
}

// A request only puts a mail in the queue: a stalled server holds none, and
// a full queue drops the mail with one line that names the account and the
// event, never the address, the subject or the text.
func TestMailQueueBounded(t *testing.T) {
	n, d, _ := newNotifier(t)
	lg, out := logs.NewRecorder()
	n.Logger = lg
	m := &heldMailer{started: make(chan string, 10), release: make(chan struct{})}
	n.Mail, n.Queue = m, 2
	d.SetNotify("pen1", Returned, "email", true)
	e := ev(store.EventStatus)
	e.Actor, e.Action, e.Reason, e.Title = "rev1", "return", "zqreason7f3kq", "zqtitle7f3kq"
	handled := make(chan struct{})
	go func() {
		n.Handle(e) // the sender takes it and is held
		<-m.started
		for range 3 { // two wait, the third finds the queue full
			n.Handle(e)
		}
		close(handled)
	}()
	select {
	case <-handled:
	case <-time.After(10 * time.Second):
		close(m.release)
		t.Fatal("a request waited for the mail server")
	}
	drops := out.With("notification email dropped")
	if len(drops) != 1 || drops[0].Level != slog.LevelWarn || drops[0].Str("user") != "pen1" || drops[0].Str("event") != Returned {
		t.Fatalf("log:\n%s", out.Text())
	}
	if n.Sending() != 3 {
		t.Fatalf("%d mails waiting or being sent, want 3", n.Sending())
	}
	close(m.release)
	n.Wait()
	if len(m.sent) != 3 || n.Sending() != 0 {
		t.Fatalf("%d sent, %d left", len(m.sent), n.Sending())
	}
	if text := out.Text(); strings.Contains(text, "acme.example") || strings.Contains(text, "zq") || strings.Contains(text, "Returned to me") {
		t.Fatalf("the log holds an address, a subject or text:\n%s", text)
	}
}

// Notices for one account within the window go as one mail, which holds
// each notice as its own mail would; another account's notice is its own
// mail. Wait sends the open windows at once.
func TestMailBatch(t *testing.T) {
	n, d, m := newNotifier(t)
	lg, out := logs.NewRecorder()
	n.Logger = lg
	n.Batch = time.Hour
	for _, k := range []string{Returned, Approved, Check} {
		d.SetNotify("pen1", k, "email", true)
	}
	d.SetNotify("rev1", Review, "email", true)
	e := ev(store.EventStatus)
	e.Actor, e.Action, e.Reason = "rev1", "return", "add a PoC"
	n.Handle(e)
	e.Actor, e.Action, e.Reason = "dir1", "approve", ""
	n.Handle(e)
	e.Actor, e.Action = "pen1", "submit" // rev1 is asked
	n.Handle(e)
	c := ev(store.EventCheck)
	c.Actor, c.State, c.Errors = "rev1", "done", 2
	n.Handle(c)
	if n.Sending() != 2 {
		t.Fatalf("%d mails to come, want two windows", n.Sending())
	}
	m.mu.Lock()
	early := len(m.sent)
	m.mu.Unlock()
	if early != 0 {
		t.Fatalf("%d mails went before the window ended", early)
	}
	n.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) != 2 {
		t.Fatalf("mails %+v", m.sent)
	}
	var joined, own mail
	for _, x := range m.sent {
		switch x.to {
		case "pen1@acme.example":
			joined = x
		case "rev1@acme.example":
			own = x
		}
	}
	if joined.subject != "[YARS] 3 notices" || strings.Count(joined.body, "https://yars.example.com/e/demo/f/005") != 3 {
		t.Fatalf("joined %+v", joined)
	}
	for _, want := range []string{"Returned to me · rev1", "add a PoC", "Approved · dir1", "Check finished · rev1", "2 errors"} {
		if !strings.Contains(joined.body, want) {
			t.Errorf("the joined mail lacks %q:\n%s", want, joined.body)
		}
	}
	if own.subject != "[YARS] Review requested: F-005 SQL injection" {
		t.Fatalf("own %+v", own)
	}
	sent := out.With("notification email sent")
	var lines []string
	for _, r := range sent {
		lines = append(lines, r.Str("user")+":"+r.Str("notices")+":"+r.Str("event"))
	}
	if len(sent) != 2 || !strings.Contains(strings.Join(lines, ","), "pen1:3:") || !strings.Contains(strings.Join(lines, ","), "rev1::review") {
		t.Fatalf("log:\n%s", out.Text())
	}
	if text := out.Text(); strings.Contains(text, "acme.example") || strings.Contains(text, "add a PoC") || strings.Contains(text, "SQL injection") || strings.Contains(text, "[YARS]") {
		t.Fatalf("the log holds an address, a subject or text:\n%s", text)
	}
}

// A notice that comes while Close waits opens no window: its mail goes at
// once, and Close waits for it too.
func TestCloseSendsNoticeOfTheStop(t *testing.T) {
	n, d, _ := newNotifier(t)
	lg, out := logs.NewRecorder()
	n.Logger = lg
	m := &heldMailer{started: make(chan string, 10), release: make(chan struct{})}
	n.Mail, n.Batch = m, time.Hour
	d.SetNotify("pen1", Returned, "email", true)
	d.SetNotify("rev1", Review, "email", true)
	e := ev(store.EventStatus)
	e.Actor, e.Action = "rev1", "return"
	n.Handle(e) // pen1's window
	closed := make(chan struct{})
	go func() { n.Close(10 * time.Second); close(closed) }()
	<-m.started // Close sent pen1's window and waits
	e.Actor, e.Action = "pen1", "submit"
	n.Handle(e) // rev1 is asked during the stop
	close(m.release)
	select {
	case <-closed:
	case <-time.After(30 * time.Second):
		t.Fatal("Close did not return")
	}
	m.mu.Lock()
	sent := len(m.sent)
	m.mu.Unlock()
	if sent != 2 || n.Sending() != 0 || len(out.With("notification emails dropped at the stop")) != 0 {
		t.Fatalf("%d sent, %d left, log:\n%s", sent, n.Sending(), out.Text())
	}
}

// A notice after Close is not mailed: the stop is past its wait, so the
// mail is dropped with the stop's line, which names the count.
func TestMailAfterCloseIsLogged(t *testing.T) {
	n, d, m := newNotifier(t)
	lg, out := logs.NewRecorder()
	n.Logger = lg
	n.Batch = time.Hour
	d.SetNotify("pen1", Approved, "email", true)
	d.SetNotify("pen1", Approved, "app", true)
	n.Close(10 * time.Second) // nothing waits
	e := ev(store.EventStatus)
	e.Actor, e.Action, e.Title = "dir1", "approve", "zqtitle7f3kq"
	n.Handle(e)
	drops := out.With("notification emails dropped at the stop")
	if len(drops) != 1 || drops[0].Level != slog.LevelWarn || drops[0].Str("mails") != "1" || n.Sending() != 0 {
		t.Fatalf("%d to come, log:\n%s", n.Sending(), out.Text())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) != 0 || strings.Contains(out.Text(), "zq") || strings.Contains(out.Text(), "acme.example") {
		t.Fatalf("mails %+v, log:\n%s", m.sent, out.Text())
	}
	if got := list(t, d, "pen1"); got != "approved:dir1:" {
		t.Fatalf("the in-app notice: %s", got)
	}
}

// A Close with no mail to wait for leaves nothing that holds the notifier, and
// with it the server: a stopped timer can stay in the runtime's list until its
// time while most timers there are live.
func TestCloseWithoutMailKeepsNothing(t *testing.T) {
	for range 1000 {
		live := time.AfterFunc(time.Hour, func() {})
		t.Cleanup(func() { live.Stop() })
	}
	w := func() weak.Pointer[Notifier] {
		n := &Notifier{}
		n.Close(time.Hour)
		return weak.Make(n)
	}()
	runtime.GC()
	runtime.GC()
	if w.Value() != nil {
		t.Fatal("the closed notifier is still held")
	}
}

// A window that reaches BatchMax notices goes at once.
func TestMailBatchFull(t *testing.T) {
	n, d, m := newNotifier(t)
	n.Batch = time.Hour
	d.SetNotify("pen1", Returned, "email", true)
	e := ev(store.EventStatus)
	e.Actor, e.Action = "rev1", "return"
	for range BatchMax {
		n.Handle(e)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		m.mu.Lock()
		got := len(m.sent)
		m.mu.Unlock()
		if got == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d mails after %d notices", got, BatchMax)
		}
		time.Sleep(5 * time.Millisecond)
	}
	n.Wait()
	if m.sent[0].subject != "[YARS] "+strconv.Itoa(BatchMax)+" notices" || n.Sending() != 0 || len(m.sent) != 1 {
		t.Fatalf("%+v, %d left", m.sent[0], n.Sending())
	}
}
