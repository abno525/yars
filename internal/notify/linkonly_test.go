package notify

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// markedNotices makes a mail of each kind of notice, with a marker in each
// text a mail could carry: a finding's title and a reason (Returned, in app
// and by mail), a chat message and a team board message (Mentioned, by mail
// only), a retest's engagement name (Retest assigned) and a token's name
// (Token expiring). It returns the id of pen1's Returned notice.
func markedNotices(t *testing.T, n *Notifier, d *db.DB) int64 {
	t.Helper()
	for _, k := range []string{Returned, Retest, Token} {
		d.SetNotify("pen1", k, "email", true)
	}
	d.SetNotify("pen1", Returned, "app", true)
	d.SetNotify("rev1", Mentioned, "email", true)
	e := ev(store.EventStatus)
	e.Actor, e.Action, e.Title, e.Reason = "rev1", "return", "zqtitle7f3kq", "zqreason7f3kq"
	n.Handle(e)
	c := ev(store.EventChat)
	c.Actor, c.Title, c.Text = "pen1", "zqtitle7f3kq", "@rev1 zqchat7f3kq"
	n.Handle(c)
	n.Handle(store.Event{Kind: store.EventBoard, Actor: "pen1", Eng: "demo", Note: "L-001", Title: "zqlead7f3kq", Text: "@rev1 zqboard7f3kq"})
	n.Handle(store.Event{Kind: store.EventRetest, Actor: "dir1", Eng: "demo-rt", Title: "zqengname7f3kq", Assignee: "pen1"})
	exp := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := d.CreateToken("pen1", "h-abcd", "abcd", db.TokenSpec{Name: "zqtoken7f3kq", Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}, Expires: exp}); err != nil {
		t.Fatal(err)
	}
	if err := n.Tokens(time.Now()); err != nil {
		t.Fatal(err)
	}
	n.Wait()
	l, _ := d.Notifications("pen1", 10)
	for _, x := range l {
		if x.Event == Returned {
			return x.ID
		}
	}
	t.Fatal("no in-app notice of the return")
	return 0
}

// With link_only a mail's subject and body carry the event and a link, no
// engagement name, finding title, reason, chat or board text or token name;
// the link of a notice with an in-app row names no engagement. Without it
// the mail is as before (so the test sees the text when it is there).
func TestLinkOnlyMail(t *testing.T) {
	for _, on := range []bool{false, true} {
		n, d, m := newNotifier(t)
		n.LinkOnly = func() bool { return on }
		id := markedNotices(t, n, d)
		m.mu.Lock()
		sent := m.sent
		m.mu.Unlock()
		if len(sent) != 5 {
			t.Fatalf("link only %v: %d mails", on, len(sent))
		}
		all := ""
		for _, x := range sent {
			all += x.subject + "\n" + x.body
		}
		if !on {
			for _, want := range []string{"zqtitle7f3kq", "zqreason7f3kq", "zqchat7f3kq", "zqboard7f3kq", "zqengname7f3kq", "zqtoken7f3kq"} {
				if !strings.Contains(all, want) {
					t.Fatalf("today's mail lacks %q: the test cannot see it", want)
				}
			}
			continue
		}
		if strings.Contains(all, "zq") {
			t.Fatalf("a link-only mail holds text:\n%s", all)
		}
		for _, x := range sent {
			label := strings.TrimPrefix(x.subject, "[YARS] ")
			if label == x.subject || strings.ContainsAny(label, ":·") || x.body != label+"\n\n"+linkOf(t, x.body)+"\n" {
				t.Errorf("subject %q body %q", x.subject, x.body)
			}
			if strings.Contains(x.subject, "demo") || strings.Contains(x.subject, "F-005") || strings.Contains(x.subject, "L-001") {
				t.Errorf("the subject names the engagement or the finding: %q", x.subject)
			}
			if x.to == "pen1@acme.example" && label == "Returned to me" {
				if want := "https://yars.example.com/notifications/" + strconv.FormatInt(id, 10); linkOf(t, x.body) != want {
					t.Errorf("the link %q, want %q", linkOf(t, x.body), want)
				}
			}
		}
	}
}

// linkOf is the link line of a link-only mail.
func linkOf(t *testing.T, body string) string {
	t.Helper()
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "https://") {
			return l
		}
	}
	return ""
}

// A joined mail follows link_only too: its subject counts the notices, each
// part is the event and its link.
func TestLinkOnlyJoinedMail(t *testing.T) {
	n, d, m := newNotifier(t)
	n.LinkOnly = func() bool { return true }
	n.Batch = time.Hour
	for _, k := range []string{Returned, Approved} {
		d.SetNotify("pen1", k, "email", true)
	}
	e := ev(store.EventStatus)
	e.Title = "zqtitle7f3kq"
	e.Actor, e.Action, e.Reason = "rev1", "return", "zqreason7f3kq"
	n.Handle(e)
	e.Actor, e.Action, e.Reason = "dir1", "approve", ""
	n.Handle(e)
	n.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) != 1 {
		t.Fatalf("mails %+v", m.sent)
	}
	x := m.sent[0]
	if x.subject != "[YARS] 2 notices" || strings.Contains(x.body, "zq") || strings.Count(x.body, "https://yars.example.com/") != 2 ||
		!strings.Contains(x.body, "Returned to me\n\nhttps://") || !strings.Contains(x.body, "Approved\n\nhttps://") {
		t.Fatalf("%+v", x)
	}
}
