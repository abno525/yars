// Package notify turns YARS events into notifications for the people they
// concern: an in-app list (the inbox's Notifications) and, when the server has SMTP settings,
// email. Each user chooses the channels per event (notify_prefs).
package notify

import (
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// Notification events a user can choose channels for.
const (
	Returned  = "returned"
	Review    = "review"
	Reply     = "reply"
	Approved  = "approved"
	Mentioned = "mentioned"
	Check     = "check"
	Token     = "token"
	TakenBack = "taken_back" // the author took a finding I review back to draft
	Reverted  = "reverted"   // a finding I wrote or review went back a step, or was restored after a withdrawal
	// the keys below came later: a database that held choices before has
	// their in-app row from migration 030 (db.newNoticeKeys names them too)
	Unassigned = "unassigned" // I was taken off the reviewers of a finding in verification
	Thread     = "thread"     // a new thread on a finding I wrote
	SignedOff  = "signed_off" // a reviewer signed off a finding I wrote
	Withdrawn  = "withdrawn"  // a finding I wrote or review was withdrawn
	Reported   = "reported"   // a finding I wrote or review was marked reported
	Retest     = "retest"     // a retest was made for me
	// these two came with migration 056 (db.HandOverNoticeKeys)
	HandedOver = "handed_over" // a finding became mine to write
	Credited   = "credited"    // a finding says that I found it
)

// Event is one choosable notification event.
type Event struct{ Key, Label string }

// Events in the order the settings list them.
var Events = []Event{{Returned, "Returned to me"}, {Review, "Review requested"}, {TakenBack, "Taken back"}, {Unassigned, "Unassigned"},
	{Reply, "Reply in my thread"}, {Thread, "New thread"}, {SignedOff, "Signed off"}, {Approved, "Approved"}, {Reverted, "Reverted"},
	{Withdrawn, "Withdrawn"}, {Reported, "Reported"}, {HandedOver, "Handed to me"}, {Credited, "Credited"}, {Mentioned, "Mentioned"},
	{Check, "Check finished"}, {Retest, "Retest assigned"}, {Token, "Token expiring"}}

// Webhook is the admins' notice that a webhook was switched off after failed
// deliveries. Nobody chooses it away: it is always in app, never mailed, and
// the settings do not list it.
const Webhook = "webhook"

// Access is the directors' notice that an admin made themselves a director,
// who sees every engagement. As Webhook, nobody chooses it away.
const Access = "access"

// fixed are the events outside the choices of the settings.
var fixed = []Event{{Webhook, "Webhook off"}, {Access, "New director"}}

// Label is an event's name for people.
func Label(key string) string {
	for _, l := range [][]Event{Events, fixed} {
		for _, e := range l {
			if e.Key == key {
				return e.Label
			}
		}
	}
	return key
}

// Target is the path a notice leads to: the token list, the webhooks page,
// its finding (at the chat thread it is about, when it has one), or its
// engagement. The pages, the mail and MCP all take it from here.
func Target(x db.Notification) string {
	switch {
	case x.Event == Token:
		return "/settings#tokens"
	case x.Event == Webhook:
		if _, err := strconv.ParseUint(x.Ref, 10, 63); err == nil {
			return "/admin/webhooks?hook=" + x.Ref
		}
		return "/admin/webhooks"
	case x.Dir != "" && store.ValidID(x.Eng) && store.ValidID(x.Dir):
		return "/e/" + x.Eng + "/f/" + store.ShortID(x.Dir) + ThreadAnchor(x)
	case store.ValidID(x.Eng):
		// a lead of the team board (the id is written again from its number:
		// it goes into a Location header and a mail)
		if num, ok := store.ParseNoteID(x.Ref); ok && x.Dir == "" {
			return "/e/" + x.Eng + "/board?n=" + store.NoteID(num)
		}
		return "/e/" + x.Eng
	}
	return "/notifications"
}

// HookOff tells every admin whose account is not disabled that webhook h
// was switched off after failed deliveries. The notice names the webhook's
// host only: the whole address can hold a token, and the webhooks page the
// notice leads to shows it.
func (n *Notifier) HookOff(h db.Webhook) {
	if n.Users == nil {
		return
	}
	host := ""
	if u, err := url.Parse(h.URL); err == nil {
		host = u.Host
	}
	note := db.Notification{Event: Webhook, Title: host, Actor: "yars", Ref: strconv.FormatInt(h.ID, 10),
		Text: strconv.Itoa(h.Failures) + " deliveries given up in a row"}
	for _, u := range n.Users() {
		if !u.IsAdmin || u.Disabled {
			continue
		}
		note.User = u.Username
		if _, err := n.DB.AddNotification(note); err != nil {
			n.log().Error("notification not stored", "user", u.Username, "event", Webhook, "err", err)
		}
	}
}

// OwnDirector tells every other director whose account is not disabled that
// the admin name gave themselves the director role.
func (n *Notifier) OwnDirector(name string) {
	if n.Users == nil {
		return
	}
	note := db.Notification{Event: Access, Title: name, Actor: name, Text: "is a director now"}
	for _, u := range n.Users() {
		if u.Role != "director" || u.Disabled || u.Username == name {
			continue
		}
		note.User = u.Username
		if _, err := n.DB.AddNotification(note); err != nil {
			n.log().Error("notification not stored", "user", u.Username, "event", Access, "err", err)
		}
	}
}

// simpleEvents are the events of the simple workflow: no review, so no
// Returned to me, Review requested, Taken back, Unassigned or Signed off;
// Approved is what Complete tells the author.
var simpleEvents = []Event{{Reply, "Reply in my thread"}, {Thread, "New thread"}, {Approved, "Completed"}, {Reverted, "Reverted"},
	{Withdrawn, "Withdrawn"}, {Reported, "Reported"}, {HandedOver, "Handed to me"}, {Credited, "Credited"}, {Mentioned, "Mentioned"},
	{Check, "Check finished"}, {Retest, "Retest assigned"}, {Token, "Token expiring"}}

// EventsFor is the events the settings list in the standard workflow
// (Events) or the simple one.
func EventsFor(simple bool) []Event {
	if simple {
		return simpleEvents
	}
	return Events
}

// LabelFor is an event's name for people in the standard or the simple
// workflow: Approved reads "Completed" in the simple one; an event it does
// not list keeps its standard name.
func LabelFor(key string, simple bool) string {
	if simple && key == Approved {
		return "Completed"
	}
	return Label(key)
}

// Keys lists the event keys.
func Keys() []string {
	var out []string
	for _, e := range Events {
		out = append(out, e.Key)
	}
	return out
}

// Mailer sends one plain-text email.
type Mailer interface {
	Send(to, subject, body string) error
}

// Notifier delivers notifications (a store OnEvent subscriber).
type Notifier struct {
	DB *db.DB
	// Users lists the accounts; CanSee tells whether one is on an
	// engagement's team.
	Users  func() []config.User
	CanSee func(u config.User, eng string) bool
	// Mail sends email; when nil, MailFor gives the mailer of the current
	// config (nil = no email).
	Mail    Mailer
	MailFor func() Mailer
	// BaseURL starts the links in email.
	BaseURL func() string
	// Simple reports whether the data folder runs the simple workflow, whose
	// email names the events as it does (LabelFor); nil = standard.
	Simple func() bool
	// Logger takes the notifier's log lines; nil writes none.
	Logger *slog.Logger
	// Batch is the window in which one account's notices are joined into one
	// mail; zero sends each notice on its own. The server sets BatchWindow.
	Batch time.Duration
	// Queue is how many mails may wait to be sent; zero is MailQueue.
	Queue int
	// LinkOnly reports whether a mail carries the event and a link only, no
	// engagement, finding, title or text (smtp.link_only); nil = off.
	LinkOnly func() bool

	// the mails: those waiting, the open windows per account, how many are
	// to come (waiting, in a window, being sent), whether the sender runs;
	// closing: Close began (no window opens, a mail is queued at once);
	// closed: Close is over (a mail is dropped)
	mu      sync.Mutex
	queue   []outMail
	windows map[string]*window
	pending int
	running bool
	closing bool
	closed  bool
	idle    *sync.Cond // pending reached 0, or Close's time is over (on mu)
}

// outMail is one mail to send: one notice's, or a window's joined notices.
type outMail struct {
	user, to      string
	event         string // one notice's key ("" for a joined mail)
	eng, fid      string // one notice's engagement and finding
	notices       int
	subject, body string
	mailer        Mailer
	parts         []outMail // a joined mail's notices (none: m is one notice's)
}

// window is the notices of one account waiting to go as one mail.
type window struct {
	mails []outMail
	timer *time.Timer
}

const (
	// BatchWindow is the server's window for joining notices into one mail.
	BatchWindow = time.Minute
	// BatchMax ends a window early: a mail holds this many notices at most.
	BatchMax = 20
	// MailQueue is how many mails may wait to be sent; a mail past it is
	// dropped.
	MailQueue = 100
)

// Sending is how many mails are to come: waiting in the queue or in an open
// window, or being sent.
func (n *Notifier) Sending() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.pending
}

func (n *Notifier) log() *slog.Logger { return logs.Or(n.Logger) }

// label is an event's name in email.
func (n *Notifier) label(key string) string {
	return LabelFor(key, n.Simple != nil && n.Simple())
}

func (n *Notifier) mailer() Mailer {
	if n.Mail != nil {
		return n.Mail
	}
	if n.MailFor != nil {
		return n.MailFor()
	}
	return nil
}

// Wait sends the open windows now and returns when no mail waits and none
// is being sent.
func (n *Notifier) Wait() {
	n.mu.Lock()
	start := n.closeWindows()
	n.mu.Unlock()
	if start {
		go n.sendAll()
	}
	n.mu.Lock()
	for n.pending > 0 {
		n.cond().Wait()
	}
	n.mu.Unlock()
}

// Close sends the open windows now and waits up to d for the mails to go
// (the server's stop, once no request and no check runs any more). A notice
// meanwhile opens no window: its mail is queued at once and waited for too.
// What still waits at the end of d is dropped, and so is every mail after
// Close, each time with one line that names the count.
func (n *Notifier) Close(d time.Duration) {
	n.mu.Lock()
	n.closing = true
	start := n.closeWindows()
	n.mu.Unlock()
	if start {
		go n.sendAll()
	}
	over := false
	n.mu.Lock()
	if n.pending > 0 {
		// only with a mail to wait for: the runtime can keep a stopped timer
		// until its time, and this one holds the notifier and its server
		t := time.AfterFunc(d, func() {
			n.mu.Lock()
			over = true
			n.cond().Broadcast()
			n.mu.Unlock()
		})
		defer t.Stop()
	}
	for n.pending > 0 && !over {
		n.cond().Wait()
	}
	// from here a mail is dropped (post): nothing would wait for it
	n.closed = true
	left := len(n.queue)
	n.pending -= left
	n.queue = nil
	if n.pending <= 0 {
		n.pending = 0
		n.cond().Broadcast()
	}
	n.mu.Unlock()
	if left > 0 {
		n.stopLine(left)
	}
}

// stopLine is the line of mails the stop dropped: the count, never an
// account, an address or a text.
func (n *Notifier) stopLine(mails int) {
	n.log().Warn("notification emails dropped at the stop", "mails", mails)
}

// closeWindows takes every open window out and queues its mail (n.mu
// held); it returns whether the sender must be started.
func (n *Notifier) closeWindows() bool {
	start := false
	for user, w := range n.windows {
		start = n.closeWindow(user, w) || start
	}
	return start
}

// cond is the condition of pending reaching 0 (n.mu held).
func (n *Notifier) cond() *sync.Cond {
	if n.idle == nil {
		n.idle = sync.NewCond(&n.mu)
	}
	return n.idle
}

// done counts one mail less to come (n.mu held).
func (n *Notifier) done() {
	if n.pending--; n.pending <= 0 {
		n.pending = 0
		n.cond().Broadcast()
	}
}

// put queues m (n.mu held). counted: m is an open window's mail, counted in
// pending already. It returns whether the sender must be started, or false
// and the drop when the queue is full.
func (n *Notifier) put(m outMail, counted bool) (start, dropped bool) {
	if len(n.queue) >= cmp.Or(n.Queue, MailQueue) {
		if counted {
			n.done()
		}
		return false, true
	}
	n.queue = append(n.queue, m)
	if !counted {
		n.pending++
	}
	if n.running {
		return false, false
	}
	n.running = true
	return true, false
}

// closeWindow takes user's window w out and queues its mail (n.mu held); it
// returns whether the sender must be started. A full queue drops it.
func (n *Notifier) closeWindow(user string, w *window) bool {
	if n.windows[user] != w {
		return false // sent already
	}
	delete(n.windows, user)
	w.timer.Stop()
	m := joined(w.mails)
	start, dropped := n.put(m, true)
	if dropped {
		n.dropLine(m)
	}
	return start
}

// post puts m in its account's window when notices are joined, else in the
// queue at once, as it does while Close waits. After Close it drops m.
func (n *Notifier) post(m outMail) {
	n.mu.Lock()
	closed := n.closed
	var start, dropped bool
	switch {
	case closed:
	case n.Batch > 0 && !n.closing:
		start = n.add(m)
	default:
		start, dropped = n.put(m, false)
	}
	n.mu.Unlock()
	switch {
	case closed:
		n.stopLine(1)
	case dropped:
		n.dropLine(m)
	}
	if start {
		go n.sendAll()
	}
}

// add puts m in its account's window (n.mu held), which opens with it and is
// sent when Batch has passed, or at once when it holds BatchMax notices; it
// returns whether the sender must be started.
func (n *Notifier) add(m outMail) bool {
	if n.windows == nil {
		n.windows = map[string]*window{}
	}
	w := n.windows[m.user]
	if w == nil {
		w = &window{}
		n.windows[m.user] = w
		n.pending++ // the mail this window becomes
		user := m.user
		w.timer = time.AfterFunc(n.Batch, func() {
			n.mu.Lock()
			start := n.closeWindow(user, w)
			n.mu.Unlock()
			if start {
				go n.sendAll()
			}
		})
	}
	w.mails = append(w.mails, m)
	if len(w.mails) >= BatchMax {
		return n.closeWindow(m.user, w)
	}
	return false
}

// dropLine is the line of a mail the full queue dropped: the account and the
// event (or the count of a joined mail), never the address or the text.
func (n *Notifier) dropLine(m outMail) {
	attrs := []any{"user", m.user}
	if m.notices > 1 {
		attrs = append(attrs, "notices", m.notices)
	} else {
		attrs = append(attrs, "event", m.event)
	}
	n.log().Warn("notification email dropped", append(attrs, "queue", cmp.Or(n.Queue, MailQueue))...)
}

// sendAll sends the queue's mails one after the other until it is empty
// (the one sender).
func (n *Notifier) sendAll() {
	for {
		n.mu.Lock()
		if len(n.queue) == 0 {
			n.running = false
			n.mu.Unlock()
			return
		}
		m := n.queue[0]
		n.queue = n.queue[1:]
		n.mu.Unlock()
		n.sendMail(m)
		n.mu.Lock()
		n.done()
		n.mu.Unlock()
	}
}

// sendMail sends what m's account may still have of it and writes its one
// line: the account, and the engagement, finding and event of one notice or
// the count of a joined mail. What is left out has a line of its own.
func (n *Notifier) sendMail(m outMail) {
	keep, gone := n.still(m)
	if len(gone) > 0 {
		// no fault: an admin or a lead changed the account or the team
		n.log().Info("notification email left out", joined(gone).attrs()...)
	}
	if len(keep) == 0 {
		return
	}
	m = joined(keep)
	start := time.Now()
	err := m.mailer.Send(m.to, m.subject, m.body)
	attrs := append(m.attrs(), "ms", time.Since(start).Milliseconds())
	if err != nil {
		n.log().Warn("notification email not sent", append(attrs, "err", mailErr(err))...)
		return
	}
	n.log().Info("notification email sent", attrs...)
}

// attrs is what a log line says of m.
func (m outMail) attrs() []any {
	out := []any{"user", m.user}
	if m.notices > 1 {
		return append(out, "notices", m.notices)
	}
	// a token's notice has no engagement and no finding
	if m.eng != "" {
		out = append(out, "eng", m.eng)
	}
	if m.fid != "" {
		out = append(out, "finding", m.fid)
	}
	return append(out, "event", m.event)
}

// still parts m's notices into those its account may have now, to the address
// it has now, and the rest. A mail can wait for minutes, in its window and in
// the queue behind a slow mail server, and what Handle asked of the account can
// be out of date by then: it was disabled or deleted, or left the engagement.
// Nothing goes to an account that cannot be read.
func (n *Notifier) still(m outMail) (keep, gone []outMail) {
	var accounts []config.User
	if n.Users != nil {
		accounts = n.Users()
	}
	i := slices.IndexFunc(accounts, func(u config.User) bool { return u.Username == m.user })
	ok := i >= 0 && !accounts[i].Disabled && accounts[i].Email != ""
	parts := m.parts
	if len(parts) == 0 {
		parts = []outMail{m}
	}
	for _, x := range parts {
		// a token's notice is about no engagement
		if ok && (x.eng == "" || n.CanSee == nil || n.CanSee(accounts[i], x.eng)) {
			x.to = accounts[i].Email
			keep = append(keep, x)
		} else {
			gone = append(gone, x)
		}
	}
	return keep, gone
}

// joined is the mail of a window's notices: the notice's own when it holds
// one, else one mail that holds each notice's text as its own mail would,
// one after the other.
func joined(ms []outMail) outMail {
	if len(ms) == 1 {
		return ms[0]
	}
	last := ms[len(ms)-1]
	bodies := make([]string, len(ms))
	for i, m := range ms {
		bodies[i] = strings.TrimRight(m.body, "\n")
	}
	return outMail{user: last.user, to: last.to, notices: len(ms), mailer: last.mailer, parts: ms,
		subject: "[YARS] " + strconv.Itoa(len(ms)) + " notices",
		body:    strings.Join(bodies, "\n\n"+strings.Repeat("-", 40)+"\n\n") + "\n"}
}

// recipients maps who should hear about e to the event key.
func recipients(e store.Event) map[string]string {
	out := map[string]string{}
	add := func(user, key string) {
		if user != "" && user != e.Actor {
			if _, ok := out[user]; !ok {
				out[user] = key
			}
		}
	}
	// authors tells the author and the co-authors
	authors := func(key string) {
		add(e.Author, key)
		for _, u := range e.CoAuthors {
			add(u, key)
		}
	}
	// both tells the authors and the reviewers
	both := func(key string) {
		authors(key)
		for _, u := range e.Reviewers {
			add(u, key)
		}
	}
	switch e.Kind {
	case store.EventReviewers:
		// on a draft there is nothing to review yet: submit asks them, and
		// one taken off the list before that was never asked
		if e.State == "verification" {
			for _, u := range e.Added {
				add(u, Review)
			}
			for _, u := range e.Removed {
				add(u, Unassigned)
			}
		}
	case store.EventUpdated:
		// their sign-off is gone with the content it was for: the finding
		// waits for them again
		for _, u := range e.Voided {
			add(u, Review)
		}
		for _, u := range e.Credited {
			add(u, Credited)
		}
	case store.EventCreated:
		for _, u := range e.Credited {
			add(u, Credited)
		}
	case store.EventHandOver:
		add(e.Assignee, HandedOver)
	case store.EventStatus:
		switch e.Action {
		case "submit":
			for _, u := range e.Reviewers {
				add(u, Review)
			}
		case "return":
			authors(Returned)
		case "clear":
			authors(SignedOff)
		case "approve", "complete":
			// complete is the simple workflow's approval
			authors(Approved)
			for _, u := range e.Finders {
				add(u, Approved)
			}
		case "take_back":
			// it left their queue, and any sign-off they gave is gone
			for _, u := range e.Reviewers {
				add(u, TakenBack)
			}
		case "reopen", "unreport", "revise":
			// back a step, with a reason, for its author and reviewers;
			// revise restores a withdrawn finding to a draft
			both(Reverted)
		case "withdraw":
			both(Withdrawn)
		case "report":
			both(Reported)
		}
	case store.EventChat:
		// the more specific notice first: add keeps the first key of a name
		for _, u := range store.Mentions(e.Text) {
			add(u, Mentioned)
		}
		add(e.ReplyTo, Reply)
		if e.Reply == "" {
			authors(Thread) // a new thread on their finding
		}
	case store.EventBoard:
		for _, u := range store.Mentions(e.Text) {
			add(u, Mentioned)
		}
	case store.EventRetest:
		add(e.Assignee, Retest)
	case store.EventCheck:
		// a run the author started tells them nothing: they are on the page.
		// One of many runs started with one press (Check stale) tells them
		// only when it left an open error, which is theirs to act on: a
		// press after a rule's comment changed is no hundred notices
		if e.Bulk && e.Errors == 0 {
			break
		}
		authors(Check)
	}
	return out
}

// text is the line shown with the notification.
func text(e store.Event) string {
	switch e.Kind {
	case store.EventStatus:
		return e.Reason
	case store.EventUpdated:
		if len(e.Voided) > 0 {
			return "sign-off voided"
		}
	case store.EventChat, store.EventBoard:
		t := strings.Join(strings.Fields(e.Text), " ")
		if r := []rune(t); len(r) > 200 {
			t = string(r[:200]) + "…"
		}
		return t
	case store.EventCheck:
		if e.State == db.RunFailed {
			return "failed"
		}
		return plural(e.Errors, "error") + " · " + plural(e.Warnings, "warning")
	}
	return ""
}

func plural(n int, w string) string {
	if n == 1 {
		return "1 " + w
	}
	return strconv.Itoa(n) + " " + w + "s"
}

// Handle notifies the people e concerns, on the channels they chose.
func (n *Notifier) Handle(e store.Event) {
	to := recipients(e)
	if len(to) == 0 {
		return
	}
	var accounts []config.User
	if n.Users != nil {
		accounts = n.Users()
	}
	names := make([]string, 0, len(to))
	for u := range to {
		names = append(names, u)
	}
	slices.Sort(names)
	mail := n.mailer()
	for _, name := range names {
		i := slices.IndexFunc(accounts, func(u config.User) bool { return u.Username == name })
		if i < 0 || accounts[i].Disabled || (n.CanSee != nil && !n.CanSee(accounts[i], e.Eng)) {
			continue
		}
		u, key := accounts[i], to[name]
		n.deliver(u, db.Notification{User: u.Username, Event: key, Eng: e.Eng, Dir: e.Dir, Fid: e.Fid, Title: e.Title, Actor: e.Actor, Text: text(e), Thread: thread(e), Ref: e.Note, Token: e.Token}, mail)
	}
}

// thread is the chat thread e is about: the message a reply answers, else
// the message itself (it starts a thread); "" for any other event, and for
// an id that is not a plain ID (it becomes part of a link).
func thread(e store.Event) string {
	if e.Kind != store.EventChat {
		return ""
	}
	id := e.Reply
	if id == "" {
		id = e.MsgID
	}
	if !store.ValidID(id) {
		return ""
	}
	return id
}

// ThreadAnchor is the fragment of a finding's address that leads to the chat
// thread a notice is about ("#t-<id>", the thread's element on the page), ""
// when the notice has none. The id is checked again here: the fragment goes
// into a Location header and a mail.
func ThreadAnchor(x db.Notification) string {
	if x.Thread == "" || !store.ValidID(x.Thread) {
		return ""
	}
	return "#t-" + x.Thread
}

// deliver stores note in u's list and emails it, as u chose for its event.
func (n *Notifier) deliver(u config.User, note db.Notification, mail Mailer) {
	var id int64 // the in-app notice, which a link-only mail links to
	if n.DB.Wants(u.Username, note.Event, "app") {
		var err error
		if id, err = n.DB.AddNotification(note); err != nil {
			n.log().Error("notification not stored", "user", u.Username, "eng", note.Eng, "finding", note.Fid, "err", err)
			id = 0
		}
	}
	n.email(u, note, mail, id)
}

// email mails note to u when u chose email for its event (and has an
// address, and the server can send): into u's window when notices are
// joined, else into the queue. Nothing here waits for the mail server. id
// is the notice's in-app row (0: none).
func (n *Notifier) email(u config.User, note db.Notification, mail Mailer, id int64) {
	if mail == nil || u.Email == "" || !n.DB.Wants(u.Username, note.Event, "email") {
		return
	}
	subject, body := n.mailFor(note, id)
	n.post(outMail{user: u.Username, to: u.Email, event: note.Event, eng: note.Eng, fid: note.Fid, notices: 1,
		subject: subject, body: body, mailer: mail})
}

// mailErr is a mail that was not sent, in a few words for the log: the SMTP
// reply code when the server refused it, `TLS required` for a server without
// STARTTLS, `timeout` for a step past its deadline, `TLS` for a handshake or
// certificate that failed, else that it was not delivered. A server's own
// words are left out: a refusal quotes the recipient's address ("550 5.1.1
// <name@client.example>: Recipient address rejected"), and an account's
// address is not for the log; nor is the host. The mail is not sent again.
func mailErr(err error) string {
	var (
		reply   *textproto.Error
		timeout interface{ Timeout() bool }
		cert    *tls.CertificateVerificationError
		record  tls.RecordHeaderError
		alert   tls.AlertError
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
	)
	switch {
	case errors.As(err, &reply):
		return "SMTP " + strconv.Itoa(reply.Code)
	case errors.Is(err, ErrTLSRequired):
		return "TLS required"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &cert), errors.As(err, &record), errors.As(err, &alert), errors.As(err, &unknown), errors.As(err, &host):
		return "TLS"
	}
	return "not delivered"
}

// TokenSoon is how long before its expiry a token's owner is told, once;
// the token lists tag it "Expires soon" from then on.
const TokenSoon = 7 * 24 * time.Hour

// Tokens tells the owner of each token with less than TokenSoon left that
// it expires (once per token; a disabled account is not told, and is told
// once enabled again if the token is still about to expire). The notice is
// by yars, titled with the token's name (its ending when it has none).
func (n *Notifier) Tokens(now time.Time) error {
	l, err := n.DB.TokensExpiring(now, TokenSoon)
	if err != nil || len(l) == 0 {
		return err
	}
	var accounts []config.User
	if n.Users != nil {
		accounts = n.Users()
	}
	mail := n.mailer()
	for _, t := range l {
		i := slices.IndexFunc(accounts, func(u config.User) bool { return u.Username == t.User })
		if i < 0 || accounts[i].Disabled {
			continue
		}
		kind := "MCP"
		if t.Kind == db.TokenGit {
			kind = "Git"
		}
		title := t.Name
		if title == "" {
			title = "…" + t.Last4
		}
		exp, _ := time.Parse(time.RFC3339, t.Expires) // TokensExpiring parsed it
		note := db.Notification{User: t.User, Event: Token, Title: title, Actor: "yars",
			Text: kind + " · …" + t.Last4 + " · expires " + exp.Local().Format("2006-01-02")}
		// the claim and the in-app notice are one transaction; email after it
		var inApp *db.Notification
		if n.DB.Wants(t.User, Token, "app") {
			inApp = &note
		}
		if ok, err := n.DB.TokenNoted(t.ID, inApp); err != nil || !ok {
			if err != nil {
				return err
			}
			continue // told already, or revoked meanwhile
		}
		n.email(accounts[i], note, mail, 0)
	}
	return nil
}

// mailFor is the subject and the body of x's mail; id is its in-app row (0:
// none). With link_only both hold the event's label and the body a link,
// nothing else: the notice's own page in the app when it has a row (its
// address names no engagement), else the page it is about.
func (n *Notifier) mailFor(x db.Notification, id int64) (string, string) {
	base := ""
	if n.BaseURL != nil {
		base = n.BaseURL()
	}
	if n.LinkOnly != nil && n.LinkOnly() {
		label, link := n.label(x.Event), base+Target(x)
		if id > 0 {
			link = base + "/notifications/" + strconv.FormatInt(id, 10)
		}
		return "[YARS] " + label, label + "\n\n" + link + "\n"
	}
	if x.Event == Token {
		subject := "[YARS] " + Label(x.Event) + ": " + x.Title
		return subject, Label(x.Event) + " · " + x.Actor + "\n" + x.Title + " · " + x.Text + "\n\n" + base + "/settings#tokens\n"
	}
	// what it is about: the finding's ID or the lead's, then the title (a
	// retest's notice has the title alone)
	about := x.Title
	if id := cmp.Or(x.Fid, x.Ref); id != "" {
		about = id + " " + x.Title
	}
	subject := "[YARS] " + n.label(x.Event) + ": " + about
	// who did it, and the API token they did it through (an MCP call)
	by := x.Actor
	if x.Token > 0 {
		by += " via token #" + strconv.FormatInt(x.Token, 10)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s · %s\n%s · %s\n", n.label(x.Event), by, x.Eng, about)
	if x.Text != "" {
		b.WriteString("\n" + x.Text + "\n")
	}
	b.WriteString("\n" + base + Target(x) + "\n")
	return subject, b.String()
}

// SMTP sends email through the configured server.
type SMTP struct {
	Cfg config.SMTPConfig
	// Now is the clock a mail's Date comes from; nil = time.Now.
	Now func() time.Time
	// Roots are the certificates a server's is checked against; nil = the
	// system's. Only a test sets them.
	Roots *x509.CertPool
	// Implicit: TLS from the first byte, as on port 465 (which a test cannot
	// listen on).
	Implicit bool
	// Step bounds each step of the conversation (zero: StepTimeout); Dial
	// the connection and an implicit TLS handshake (zero: DialTimeout).
	Step, Dial time.Duration
}

// NewSMTP is the mailer for c, or nil when email isn't configured.
func NewSMTP(c config.SMTPConfig) Mailer {
	if !c.Configured() {
		return nil
	}
	return SMTP{Cfg: c}
}

// The deadlines of a mail: the connection (with an implicit TLS handshake),
// then each step of the conversation.
const (
	DialTimeout = 10 * time.Second
	StepTimeout = 30 * time.Second
)

// ErrTLSRequired is a server that offers no STARTTLS: the mail is not sent,
// unless smtp.plain_local_relay allows plain to a relay on this machine.
var ErrTLSRequired = errors.New("smtp: the server offers no STARTTLS")

// Send sends one mail over TLS: from the first byte on port 465 (or with
// Implicit), else after a STARTTLS that must succeed with a certificate
// verified for the host. Only smtp.plain_local_relay sends without TLS. Each
// step has its deadline, so a stalled server ends the mail.
func (m SMTP) Send(to, subject, body string) error {
	host := m.Cfg.Host
	addr := net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), strconv.Itoa(m.Cfg.Port))
	plain := m.Cfg.PlainLocalRelay
	implicit := !plain && (m.Implicit || m.Cfg.Port == 465)
	conf := &tls.Config{ServerName: strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), MinVersion: tls.VersionTLS12, RootCAs: m.Roots}
	dialer := &net.Dialer{Timeout: cmp.Or(m.Dial, DialTimeout)}
	var conn net.Conn
	var err error
	if implicit {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, conf)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	// the deadline is set on the connection before each step; on the plain
	// connection it holds for the TLS that STARTTLS puts over it too
	step := cmp.Or(m.Step, StepTimeout)
	next := func() { conn.SetDeadline(time.Now().Add(step)) }
	next()
	// the server's name for the login. A plain relay is on this machine and
	// is named localhost: Go's PlainAuth sends a password without TLS only to
	// a server named localhost, 127.0.0.1 or ::1, and a relay at 127.0.0.2 or
	// [::1] would be refused the login
	name := host
	if plain {
		name = "localhost"
	}
	c, err := smtp.NewClient(conn, name) // reads the greeting
	if err != nil {
		return err
	}
	defer c.Close()
	next()
	if err := c.Hello("localhost"); err != nil {
		return err
	}
	if !implicit && !plain {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return ErrTLSRequired
		}
		next()
		if err := c.StartTLS(conf); err != nil {
			return err
		}
	}
	if m.Cfg.Username != "" {
		next()
		if err := c.Auth(smtp.PlainAuth("", m.Cfg.Username, os.Getenv(m.Cfg.PasswordEnv), name)); err != nil {
			return err
		}
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	msg := messageAt(m.Cfg.From, to, subject, body, now(), newMessageID(m.Cfg.From))
	next()
	if err := c.Mail(m.Cfg.From); err != nil {
		return err
	}
	next()
	if err := c.Rcpt(to); err != nil {
		return err
	}
	next()
	w, err := c.Data()
	if err != nil {
		return err
	}
	next()
	if _, err := w.Write(msg); err != nil {
		return err
	}
	next()
	if err := w.Close(); err != nil { // the server's answer to the end of the data
		return err
	}
	next()
	c.Quit() // the mail is accepted: a lost goodbye changes nothing
	return nil
}

// msgIDDomain is a host name as a Message-ID takes it after the @.
var msgIDDomain = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// newMessageID is a mail's Message-ID: random, at the domain of the sender
// address (smtp.from, a bare address). It names no finding, engagement or
// account, and nothing of the recipient. A sender without a usable domain
// gets a reserved one, so the ID is still well formed.
func newMessageID(from string) string {
	b := make([]byte, 16)
	rand.Read(b)
	domain := "yars.invalid"
	from = oneLine(from)
	if i := strings.LastIndexByte(from, '@'); i >= 0 && msgIDDomain.MatchString(from[i+1:]) {
		domain = from[i+1:]
	}
	return "<" + hex.EncodeToString(b) + "@" + domain + ">"
}

// oneLine keeps a header value on one line.
func oneLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

// message is messageAt now, with a new Message-ID.
func message(from, to, subject, body string) []byte {
	return messageAt(from, to, subject, body, time.Now(), newMessageID(from))
}

// messageAt is a plain-text email with CRLF line ends, dated at and known by
// id (a Message-ID with its angle brackets). Strict servers refuse or mark
// down a mail without a Date; clients thread and drop doubles by the ID.
func messageAt(from, to, subject, body string, at time.Time, id string) []byte {
	var b strings.Builder
	b.WriteString("Date: " + at.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: " + oneLine(id) + "\r\n")
	b.WriteString("From: " + oneLine(from) + "\r\n")
	b.WriteString("To: " + oneLine(to) + "\r\n")
	b.WriteString("Subject: " + subjectText(subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	// lines of 76 characters, all ASCII, whatever the text is: a paragraph can
	// be longer than a line of a mail may be (998 bytes, RFC 5322 2.1.1), and
	// not every server takes text beyond ASCII as it is. It writes CRLF line
	// ends. A strings.Builder does not fail
	q := quotedprintable.NewWriter(&b)
	q.Write([]byte(body))
	q.Close()
	return []byte(b.String())
}

// subjectText is subject as its header holds it: as it is when it is ASCII and
// fits a line of a mail, else in encoded words, each on a line of its own. In
// one line those of a long title are more than a line may have.
func subjectText(subject string) string {
	s := oneLine(subject)
	enc := mime.QEncoding.Encode("utf-8", s)
	if enc != s {
		return strings.ReplaceAll(enc, "?= =?", "?=\r\n =?")
	}
	if len("Subject: "+s) <= 998 {
		return s
	}
	// the mime package leaves ASCII as it is, however long. 45 bytes are 60 in
	// base64, and an encoded word has 75 at most (RFC 2047, 2)
	var words []string
	for part := range slices.Chunk([]byte(s), 45) {
		words = append(words, "=?utf-8?b?"+base64.StdEncoding.EncodeToString(part)+"?=")
	}
	return strings.Join(words, "\r\n ")
}
