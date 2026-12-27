package notify

import (
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	netmail "net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// returned is a finding of eng sent back to pen1 by rev1.
func returned(eng string) store.Event {
	e := ev(store.EventStatus)
	e.Eng, e.Actor, e.Action, e.Reason = eng, "rev1", "return", "add a PoC"
	return e
}

// A mail waits in its window, or in the queue behind a slow mail server. Right
// before it goes, the account is asked again: one that is disabled or gone, or
// has left the engagement, gets no mail, and one line says so.
func TestMailAsksTheAccountAgain(t *testing.T) {
	type now struct {
		sees  bool
		users []config.User
	}
	pen1 := func(change func(*config.User)) []config.User {
		l := slices.Clone(users)
		change(&l[0])
		return l
	}
	for _, c := range []struct {
		what string
		now  now
		to   string // "": no mail
	}{
		{"as it was", now{true, users}, "pen1@acme.example"},
		{"off the team", now{false, users}, ""},
		{"disabled", now{true, pen1(func(u *config.User) { u.Disabled = true })}, ""},
		{"account deleted", now{true, users[1:]}, ""},
		{"another address", now{true, pen1(func(u *config.User) { u.Email = "new@acme.example" })}, "new@acme.example"},
		{"no address", now{true, pen1(func(u *config.User) { u.Email = "" })}, ""},
	} {
		for _, where := range []string{"window", "queue"} {
			t.Run(c.what+", "+where, func(t *testing.T) {
				n, d, m := newNotifier(t)
				lg, out := logs.NewRecorder()
				n.Logger = lg
				at := now{true, users}
				n.CanSee = func(u config.User, _ string) bool { return at.sees || u.Username != "pen1" }
				n.Users = func() []config.User { return at.users }
				d.SetNotify("pen1", Returned, "email", true)
				d.SetNotify("rev1", Review, "email", true)
				want := 0
				var sent func() []mail
				if where == "window" {
					n.Batch = time.Hour
					n.Handle(returned("demo"))
					at = c.now
					n.Wait()
					sent = func() []mail { return m.sent }
				} else {
					held := &heldMailer{started: make(chan string, 10), release: make(chan struct{})}
					n.Mail = held
					e := ev(store.EventStatus)
					e.Actor, e.Action = "dir1", "submit" // rev1's mail holds the queue
					n.Handle(e)
					<-held.started
					n.Handle(returned("demo"))
					at = c.now
					close(held.release)
					n.Wait()
					want = 1
					sent = func() []mail { return held.sent }
				}
				if c.to != "" {
					want++
				}
				got := sent()
				if len(got) != want || c.to != "" && got[want-1].to != c.to {
					t.Fatalf("mails %+v, want %d, the last to %q", got, want, c.to)
				}
				lines := out.With("notification email left out")
				if c.to != "" {
					if len(lines) != 0 {
						t.Fatalf("log:\n%s", out.Text())
					}
					return
				}
				if len(lines) != 1 || lines[0].Level != slog.LevelInfo || lines[0].Str("user") != "pen1" || lines[0].Str("eng") != "demo" ||
					lines[0].Str("finding") != "F-005" || lines[0].Str("event") != Returned {
					t.Fatalf("log:\n%s", out.Text())
				}
				if n.Sending() != 0 || strings.Contains(out.Text(), "acme.example") || strings.Contains(out.Text(), "PoC") {
					t.Fatalf("%d to come, log:\n%s", n.Sending(), out.Text())
				}
			})
		}
	}
}

// A joined mail holds the notices its account may still have: with one of two
// engagements left, it is the other notice's own mail.
func TestJoinedMailWithoutAnEngagementThatWasLeft(t *testing.T) {
	n, d, m := newNotifier(t)
	lg, out := logs.NewRecorder()
	n.Logger = lg
	n.Batch = time.Hour
	left := ""
	n.CanSee = func(_ config.User, eng string) bool { return eng != left }
	d.SetNotify("pen1", Returned, "email", true)
	for _, eng := range []string{"demo", "beta", "demo"} {
		n.Handle(returned(eng))
	}
	left = "demo"
	n.Wait()
	if len(m.sent) != 1 || m.sent[0].subject != "[YARS] Returned to me: F-005 SQL injection" || strings.Contains(m.sent[0].body, "demo") || !strings.Contains(m.sent[0].body, "/e/beta/f/005") {
		t.Fatalf("mails %+v", m.sent)
	}
	lines := out.With("notification email left out")
	if len(lines) != 1 || lines[0].Str("user") != "pen1" || lines[0].Str("notices") != "2" {
		t.Fatalf("log:\n%s", out.Text())
	}
	if sent := out.With("notification email sent"); len(sent) != 1 || sent[0].Str("eng") != "beta" {
		t.Fatalf("log:\n%s", out.Text())
	}
}

// A token's notice is about no engagement: it goes to an account that sees
// none.
func TestTokenMailOfAnAccountWithoutATeam(t *testing.T) {
	n, d, m := newNotifier(t)
	n.CanSee = func(config.User, string) bool { return false }
	now := time.Now()
	exp := now.Add(24 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := d.CreateToken("pen1", "h-abcd", "abcd", db.TokenSpec{Name: "laptop", Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}, Expires: exp}); err != nil {
		t.Fatal(err)
	}
	d.SetNotify("pen1", Token, "email", true)
	if err := n.Tokens(now); err != nil {
		t.Fatal(err)
	}
	n.Wait()
	if len(m.sent) != 1 || m.sent[0].subject != "[YARS] Token expiring: laptop" {
		t.Fatalf("mails %+v", m.sent)
	}
}

// A line of a mail has 998 bytes at most (RFC 5322, 2.1.1), however long a
// paragraph or a title is, and the headers name the encoding of the text. Read
// back, the text and the subject are what was written.
func TestMailLinesAndEncoding(t *testing.T) {
	const about = "[YARS] Returned to me: F-005 "
	for _, c := range []struct{ subject, text string }{
		{about + strings.Repeat("Ü", 200), strings.Repeat("Prüfe das. ", 360) + "\n\n.\n1 = 1 \nhttps://yars.example.com/e/demo/f/005\n"},
		{about + strings.Repeat("x", 2000), strings.Repeat("x", 4000) + "\n"},
		{about + strings.Repeat("two  words ", 200) + "end", "short\n"},
	} {
		subject, text := c.subject, c.text
		msg := string(message("yars@acme.example", "pen1@acme.example", subject, text))
		for _, line := range strings.Split(msg, "\r\n") {
			if len(line) > 998 || strings.ContainsAny(line, "\r\n") {
				t.Errorf("a line of %d bytes: %.60q", len(line), line)
			}
			for _, r := range line {
				if r > 126 {
					t.Fatalf("a byte beyond ASCII in %.60q", line)
				}
			}
		}
		m, err := netmail.ReadMessage(strings.NewReader(msg))
		if err != nil {
			t.Fatal(err)
		}
		if got := m.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
			t.Errorf("Content-Transfer-Encoding %q", got)
		}
		if got, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil || got != subject {
			t.Errorf("subject %q %v", got, err)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
		if got := strings.ReplaceAll(string(body), "\r\n", "\n"); err != nil || got != text {
			t.Errorf("read back (%v): %.80q, want %.80q", err, got, text)
		}
	}
}
