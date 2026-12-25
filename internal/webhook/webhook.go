// Package webhook sends YARS events to outside services: each event a
// webhook takes is queued in the database (webhook_deliveries) and POSTed
// as JSON by a background worker, signed with the webhook's secret
// (X-YARS-Signature: sha256=<HMAC-SHA256 of "timestamp.body">, the time in
// X-YARS-Timestamp). A failed try is retried with a growing wait, at most
// MaxTries times.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/outbound"
	"github.com/abno525/yars/internal/store"
)

// Events are the events a webhook can take, in the order the form lists
// them.
var Events = []string{store.EventStatus, store.EventCreated, store.EventUpdated, store.EventChat, store.EventExport, store.EventCheck,
	store.EventReviewers, store.EventRetestResult, store.EventMerged, store.EventMoved, store.EventDeleted, store.EventResolved,
	store.EventEngCreated, store.EventEngArchived, store.EventEngDeleted, store.EventTeam}

const (
	// MaxTries is how often a delivery is tried before it is given up: with
	// the waits of wait, about three and a half hours after the first try.
	MaxTries = 12
	// Backoff is the wait after the first failed try; it doubles each time,
	// up to MaxBackoff.
	Backoff = 10 * time.Second
	// MaxBackoff is the longest wait between two tries.
	MaxBackoff = time.Hour
	// DisableAfter is how many deliveries given up in a row switch a webhook
	// off.
	DisableAfter = 5
	// MaxSenders is how many webhooks Run sends to at once. Each webhook has
	// one sender, so a slow or dead receiver holds its own deliveries only.
	MaxSenders = 8
	// poll is how often the worker looks for due retries.
	poll = 5 * time.Second
)

// wait is the wait after a delivery's failed try number tries (1 = the
// first): 10 s, 20 s, 40 s, … doubling, an hour at most. The first waits are
// short, so a receiver's restart is bridged; the late ones cover an outage.
func wait(tries int) time.Duration {
	w := Backoff
	for i := 1; i < tries && w < MaxBackoff; i++ {
		w *= 2
	}
	return min(w, MaxBackoff)
}

// Sealer encrypts the stored secrets (secret.Box).
type Sealer interface {
	Encrypt(string) (string, error)
	Decrypt(string) (string, error)
}

// Service queues and sends webhook deliveries.
type Service struct {
	DB      *db.DB
	Secrets func() (Sealer, error)
	Client  *http.Client     // default: outbound.Client, 10 s timeout
	Now     func() time.Time // default time.Now
	BaseURL func() string    // links in payloads ("" = paths)
	// Logger takes the service's log lines; nil writes none.
	Logger *slog.Logger
	// SwitchedOff is told of a webhook the service switched off after
	// DisableAfter deliveries given up in a row (the admins' notice); nil
	// tells nobody.
	SwitchedOff func(h db.Webhook)

	kickOnce sync.Once
	kick     chan struct{}
	// a lock per webhook, held by whoever sends its deliveries (a sender of
	// Run, or RunDue), so a delivery is never sent twice at once
	locksMu sync.Mutex
	locks   map[int64]*sync.Mutex
}

// hookLock is webhook id's sending lock.
func (s *Service) hookLock(id int64) *sync.Mutex {
	s.locksMu.Lock()
	defer s.locksMu.Unlock()
	if s.locks == nil {
		s.locks = map[int64]*sync.Mutex{}
	}
	l := s.locks[id]
	if l == nil {
		l = &sync.Mutex{}
		s.locks[id] = l
	}
	return l
}

func (s *Service) log() *slog.Logger { return logs.Or(s.Logger) }

func (s *Service) kicks() chan struct{} {
	s.kickOnce.Do(func() { s.kick = make(chan struct{}, 1) })
	return s.kick
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) wake() {
	select {
	case s.kicks() <- struct{}{}:
	default:
	}
}

// ValidURL accepts an absolute http or https address.
func ValidURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("URL must be an http or https address")
	}
	return nil
}

// Scope is which engagements a webhook takes and how much of each event it
// is sent.
type Scope struct {
	All  bool     // every engagement, those made later too
	Engs []string // otherwise these engagements (IDs); none is nothing
	Full bool     // the whole payload; otherwise the metadata only
}

// ValidScope accepts every engagement or a list of engagement IDs.
func ValidScope(sc Scope) error {
	if !sc.All && len(sc.Engs) == 0 {
		return errors.New("pick an engagement or all engagements")
	}
	for _, e := range sc.Engs {
		if !store.ValidID(e) {
			return fmt.Errorf("unknown engagement %q", e)
		}
	}
	return nil
}

// ValidEvents accepts a non-empty list of known events.
func ValidEvents(ev []string) error {
	if len(ev) == 0 {
		return errors.New("pick at least one event")
	}
	for _, e := range ev {
		if !slices.Contains(Events, e) {
			return fmt.Errorf("unknown event %q", e)
		}
	}
	return nil
}

// Sign is the X-YARS-Signature of a body sent at ts (unix seconds, the
// X-YARS-Timestamp header): the HMAC-SHA256 of "<ts>.<body>". The time is
// digits only and joined with one dot, so the signed text reads one way.
func Sign(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// newEventID is the id of one event's payload: random, so it says nothing of
// the event, and the same for every webhook, retry and redelivery of it.
func newEventID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return "evt_" + hex.EncodeToString(b)
}

// eventID reads the id out of a stored payload ("" for one queued before
// payloads had one).
func eventID(payload string) string {
	var p struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(payload), &p)
	return p.ID
}

// Create adds a webhook taking events of the engagements of sc and returns
// its id and its secret (shown once).
func (s *Service) Create(rawURL string, events []string, sc Scope, by string, line ...db.Line) (int64, string, error) {
	if err := ValidURL(rawURL); err != nil {
		return 0, "", err
	}
	if err := ValidEvents(events); err != nil {
		return 0, "", err
	}
	if err := ValidScope(sc); err != nil {
		return 0, "", err
	}
	sec, enc, err := s.newSecret()
	if err != nil {
		return 0, "", err
	}
	id, err := s.DB.AddWebhook(db.Webhook{URL: rawURL, Events: events, SecretEnc: enc, Last4: sec[len(sec)-4:], Enabled: true, CreatedBy: by,
		AllEngs: sc.All, Engs: sc.Engs, Full: sc.Full}, line...)
	return id, sec, err
}

// newSecret makes a webhook secret and its stored (encrypted) form.
func (s *Service) newSecret() (string, string, error) {
	box, err := s.Secrets()
	if err != nil {
		return "", "", err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	sec := "whsec_" + hex.EncodeToString(b)
	enc, err := box.Encrypt(sec)
	return sec, enc, err
}

// Rotate gives webhook id a new secret and returns it (shown once). The
// webhook and its deliveries stay; a delivery still waiting is signed with
// the new secret at its next try, since each try reads the secret.
func (s *Service) Rotate(id int64, line ...db.Line) (string, error) {
	sec, enc, err := s.newSecret()
	if err != nil {
		return "", err
	}
	return sec, s.DB.SetWebhookSecret(id, enc, sec[len(sec)-4:], line...)
}

// Ping queues a test delivery for webhook id (ok false: the webhook is off,
// nothing is queued). It is a delivery as any other: listed, signed, sent by
// the worker through the same client. Its payload holds the event's ID, the
// event and the time, and nothing of an engagement.
func (s *Service) Ping(id int64) (bool, error) {
	h, found, err := s.DB.WebhookByID(id)
	if err != nil {
		return false, err
	}
	if !found {
		return false, db.ErrNotFound
	}
	if !h.Enabled {
		return false, nil
	}
	base := ""
	if s.BaseURL != nil {
		base = s.BaseURL()
	}
	now := s.now()
	b, _ := json.Marshal(struct {
		ID    string `json:"id"`
		Event string `json:"event"`
		At    string `json:"at"`
		URL   string `json:"url"`
	}{newEventID(), EventPing, now.Format(time.RFC3339), base + "/"})
	if _, err := s.DB.EnqueueDelivery(id, EventPing, string(b), now); err != nil {
		return false, err
	}
	s.wake()
	return true, nil
}

// The text fields are omitted when empty: a metadata payload has none.
type findingJSON struct {
	ID        string   `json:"id"`
	Dir       string   `json:"dir,omitempty"`
	Title     string   `json:"title,omitempty"`
	Severity  string   `json:"severity,omitempty"`
	Author    string   `json:"author"`
	CoAuthors []string `json:"co_authors,omitempty"`
	FoundBy   []string `json:"found_by,omitempty"`
}

type messageJSON struct {
	ID      string `json:"id"`
	Text    string `json:"text,omitempty"`
	Section string `json:"section,omitempty"`
	Reply   string `json:"reply,omitempty"`
}

type payload struct {
	ID         string       `json:"id"`
	Event      string       `json:"event"`
	At         string       `json:"at"`
	Actor      string       `json:"actor"`
	Engagement string       `json:"engagement"`
	Finding    *findingJSON `json:"finding,omitempty"`
	// finding.status_changed
	Action string `json:"action,omitempty"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Reason string `json:"reason,omitempty"`
	// a withdrawal's type and, for a duplicate, the other finding's ID
	WithdrawType string `json:"withdraw_type,omitempty"`
	DuplicateOf  string `json:"duplicate_of,omitempty"`
	// finding.updated
	Changed []string `json:"changed,omitempty"`
	// chat.posted
	Message *messageJSON `json:"message,omitempty"`
	// export.sent
	Destination string   `json:"destination,omitempty"`
	OK          *bool    `json:"ok,omitempty"`
	Error       string   `json:"error,omitempty"`
	ExportURL   string   `json:"export_url,omitempty"`
	Findings    []string `json:"findings,omitempty"`
	// check.finished; finding.reviewers (the finding's status);
	// finding.retest_result (the result)
	State    string `json:"state,omitempty"`
	Errors   *int   `json:"errors,omitempty"`
	Warnings *int   `json:"warnings,omitempty"`
	// finding.reviewers, engagement.team: the names added and taken off
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	// finding.merged: the merged finding's ID; engagement.created: the
	// engagement a retest was made from
	Source string `json:"source,omitempty"`
	// engagement.created: pentest or retest, and its name (full only);
	// engagement.deleted: the type
	Type string `json:"type,omitempty"`
	Name string `json:"name,omitempty"`
	// engagement.deleted: how many findings it had
	FindingCount *int   `json:"finding_count,omitempty"`
	URL          string `json:"url"`
}

func (s *Service) base() string {
	if s.BaseURL != nil {
		return s.BaseURL()
	}
	return ""
}

// Payload is the JSON body sent for e to a webhook that takes the full
// payload.
func (s *Service) Payload(e store.Event) []byte {
	b, _ := json.Marshal(s.build(e))
	return b
}

// page is the address of what the event is about, a finding's without its
// folder. A deleted engagement has no page of its own, nor has a deleted
// finding: it leads to its engagement.
func (p payload) page(base string) string {
	if p.Event == store.EventEngDeleted {
		return base + "/engagements?show=deleted"
	}
	u := base + "/e/" + p.Engagement
	if p.Finding != nil && p.Event != store.EventDeleted {
		if n := store.ShortID(p.Finding.ID); n != p.Finding.ID {
			u += "/f/" + n
		}
	}
	return u
}

// meta is p cut to what a webhook that takes the metadata only is sent: the
// IDs, kinds, states, a withdrawal's type, account names and times. Every
// text a person wrote goes: the finding's title and its folder (a slug of
// the title), a reason, a chat message, an export's error (a remote error
// can quote a summary) and its page address (it can hold a title). The link
// is built from the finding's ID, never from its folder.
func (p payload) meta(base string) payload {
	p.URL = p.page(base)
	if p.Finding != nil {
		f := *p.Finding
		f.Dir, f.Title = "", ""
		p.Finding = &f
	}
	if p.Message != nil {
		m := *p.Message
		m.Text = ""
		p.Message = &m
	}
	p.Reason, p.Error, p.ExportURL, p.Name = "", "", "", ""
	return p
}

// build is the full payload of e, with a new event ID.
func (s *Service) build(e store.Event) payload {
	base := s.base()
	p := payload{ID: newEventID(), Event: e.Kind, At: e.At.UTC().Format(time.RFC3339), Actor: e.Actor, Engagement: e.Eng}
	p.URL = p.page(base)
	if e.Fid != "" {
		p.Finding = &findingJSON{ID: e.Fid, Dir: e.Dir, Title: e.Title, Severity: e.Severity, Author: e.Author, CoAuthors: e.CoAuthors, FoundBy: e.Finders}
		if e.Kind != store.EventDeleted {
			p.URL = base + "/e/" + e.Eng + "/f/" + store.ShortID(e.Dir)
		}
	}
	switch e.Kind {
	case store.EventStatus:
		p.Action, p.From, p.To, p.Reason = e.Action, e.From, e.To, e.Reason
		p.WithdrawType, p.DuplicateOf = e.WithdrawType, e.DuplicateOf
		p.Destination = e.Destination
	case store.EventUpdated:
		p.Changed = e.Changed
	case store.EventChat:
		p.Message = &messageJSON{ID: e.MsgID, Text: e.Text, Section: e.Section, Reply: e.Reply}
	case store.EventExport:
		ok := e.OK
		p.Destination, p.OK, p.Error, p.ExportURL, p.Findings = e.Destination, &ok, e.Error, e.URL, e.Findings
	case store.EventCheck:
		er, wa := e.Errors, e.Warnings
		p.State, p.Errors, p.Warnings = e.State, &er, &wa
	case store.EventReviewers:
		p.Added, p.Removed, p.State = e.Added, e.Removed, e.State
	case store.EventRetestResult:
		p.State = e.State
	case store.EventMerged:
		p.Source = e.Source
	case store.EventResolved:
		// the marker's id, and the thread it ends or opens as reply
		p.Action = e.Action
		p.Message = &messageJSON{ID: e.MsgID, Section: e.Section, Reply: e.Reply}
	case store.EventEngCreated:
		p.Type, p.Source, p.Name = e.Type, e.Source, e.Title
	case store.EventEngArchived:
		p.Action = e.Action
	case store.EventEngDeleted:
		n := e.Count
		p.Type, p.FindingCount = e.Type, &n
	case store.EventTeam:
		p.Added, p.Removed = e.Added, e.Removed
	}
	return p
}

// Handle queues e for every enabled webhook that takes it and its
// engagement (a store OnEvent subscriber): the full payload or its metadata,
// as each webhook is set, both with one event ID.
func (s *Service) Handle(e store.Event) {
	if !slices.Contains(Events, e.Kind) {
		return
	}
	hooks, err := s.DB.HooksFor(e.Kind, e.Eng)
	if err != nil {
		s.log().Error("webhooks: the webhooks of an event are not read", "event", e.Kind, "err", err)
		return
	}
	if len(hooks) == 0 {
		return
	}
	p := s.build(e)
	full, _ := json.Marshal(p)
	meta, _ := json.Marshal(p.meta(s.base()))
	for _, h := range hooks {
		body := string(meta)
		if h.Full {
			body = string(full)
		}
		if _, err := s.DB.EnqueueDelivery(h.ID, e.Kind, body, s.now()); err != nil {
			s.log().Error("webhooks: a delivery is not queued", "webhook", h.ID, "event", e.Kind, "err", err)
		}
	}
	s.wake()
}

// Redeliver queues delivery id again, due now.
func (s *Service) Redeliver(id int64) error {
	if _, err := s.DB.Redeliver(id, s.now()); err != nil {
		return err
	}
	s.wake()
	return nil
}

// RunDue sends every delivery that is due, one webhook after the other, and
// returns how many it tried. A webhook a sender of Run is sending to is
// waited for, so a delivery is never sent twice at once.
func (s *Service) RunDue() (int, error) {
	n := 0
	for {
		hooks, err := s.DB.DueHooks(s.now())
		if err != nil || len(hooks) == 0 {
			return n, err
		}
		pass := 0
		for _, id := range hooks {
			l := s.hookLock(id)
			l.Lock()
			k, err := s.drain(context.Background(), id)
			l.Unlock()
			pass += k
			if err != nil {
				return n + pass, err
			}
		}
		if n += pass; pass == 0 {
			return n, nil // a sender of Run took them meanwhile
		}
	}
}

// drain sends webhook id's due deliveries, oldest first, until none is due
// or ctx ends, and returns how many it tried; the caller holds its lock.
func (s *Service) drain(ctx context.Context, id int64) (int, error) {
	n := 0
	for {
		due, err := s.DB.DueFor(id, s.now(), 50)
		if err != nil || len(due) == 0 {
			return n, err
		}
		for _, d := range due {
			if ctx.Err() != nil {
				return n, nil
			}
			n++
			// unrecorded, it would stay due: stop until the next pass
			if err := s.attempt(ctx, d); err != nil {
				if errors.Is(err, errStopped) {
					return n, nil
				}
				return n, fmt.Errorf("webhook delivery %d: %w", d.ID, err)
			}
		}
	}
}

// errStopped is a try cut by the stop: nothing of it is recorded, so the
// delivery stays due and counts for nothing.
var errStopped = errors.New("stopped")

// attempt sends one delivery and records the result.
func (s *Service) attempt(ctx context.Context, d db.Delivery) error {
	start := time.Now()
	status, errText, why := s.send(ctx, d)
	if errText != "" && ctx.Err() != nil {
		return errStopped
	}
	next := time.Time{}
	// a test delivery is tried once: its outcome is what the admin asked for
	if errText != "" && !dropped(errText) && d.Attempts+1 < MaxTries && d.Event != EventPing {
		next = s.now().Add(wait(d.Attempts + 1))
	}
	// the try's one line: IDs, the event, the status and the try's number.
	// Never the address (its path can hold a secret), the payload or the
	// answer's words. A try without an answer says why in err, as one of
	// the fixed words of send
	attrs := []any{"webhook", d.HookID, "delivery", d.ID, "event", d.Event, "status", status, "try", d.Attempts + 1, "ms", time.Since(start).Milliseconds()}
	if why != "" {
		attrs = append(attrs, "err", why)
	}
	switch {
	case errText == "":
		s.log().Info("webhook delivered", attrs...)
	case dropped(errText):
		// no fault: an admin turned the webhook off, or took the engagement
		// off its list, with this in the queue
		s.log().Info("webhook delivery dropped", attrs...)
	case !next.IsZero():
		s.log().Warn("webhook delivery failed; it is tried again", attrs...)
	default:
		s.log().Warn("webhook delivery given up", attrs...)
	}
	// a delivery given up counts towards the switch-off when its webhook was
	// there and on, and it is no test delivery (a test of a dead address must
	// not switch the webhook off)
	counts := !dropped(errText) && why != whyRemoved && why != whyDatabase && d.Event != EventPing
	off, h, err := s.DB.FinishCounted(d.ID, status, errText, next, s.now(), counts, DisableAfter)
	if errors.Is(err, db.ErrNotFound) { // its webhook or its engagement was deleted meanwhile
		return nil
	}
	if err != nil || !off {
		return err
	}
	// switched off: one line, one audit row, one notice to the admins. What is
	// still queued for it is dropped by send, at info. The line names no
	// address; the audit log holds the address of every webhook change.
	s.log().Warn("webhook switched off after failed deliveries", "webhook", h.ID, "failures", h.Failures)
	if err := s.DB.Audit("yars", "webhook.disable", h.URL, strconv.Itoa(h.Failures)+" deliveries given up in a row"); err != nil {
		s.log().Error("webhooks: the switch-off is not in the audit log", "webhook", h.ID, "err", err)
	}
	if s.SwitchedOff != nil {
		s.SwitchedOff(h)
	}
	return nil
}

// EventPing is the event of a test delivery (Admin › Webhooks › Test): no
// webhook subscribes to it, and it is no event of the store.
const EventPing = "ping"

// errDisabled is the error of a delivery whose webhook was turned off.
const errDisabled = "webhook disabled"

// errNotListed is the error of a delivery of an engagement its webhook no
// longer takes.
const errNotListed = "engagement not listed"

// dropped reports whether errText is a delivery the webhook no longer
// wants: no fault of the receiver, not tried again, not counted.
func dropped(errText string) bool { return errText == errDisabled || errText == errNotListed }

// The words a log line gives for a try that got no HTTP answer. They are
// fixed: the stored error can name a host or a path, the log never does.
const (
	whyDatabase = "database"
	whyRemoved  = "removed"
	whyDisabled = "disabled"
	// the engagement is no longer on the webhook's list
	whyNotListed = "not listed"
	whySecret    = "secret"
	whyAddress   = "address"
	whyRedirect  = "redirect refused"
	whyNoAnswer  = "no answer"
	whyTimeout   = "timeout"
	whyDNS       = "DNS"
	whyRefused   = "connection refused"
	whyTLS       = "TLS"
)

// noAnswer is the word for a request that got no HTTP answer: the kind of
// failure, never the error's own text (it quotes the whole address, whose
// path or query can hold a secret). The word is what the delivery's row and
// the log both say.
func noAnswer(err error) string {
	var (
		dns     *net.DNSError
		cert    *tls.CertificateVerificationError
		record  tls.RecordHeaderError
		alert   tls.AlertError
		host    x509.HostnameError
		unknown x509.UnknownAuthorityError
		invalid x509.CertificateInvalidError
		timeout interface{ Timeout() bool }
	)
	switch {
	case errors.As(err, &dns):
		// before the timeout test: a name that is not answered in time is a
		// DNS failure first
		return whyDNS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return whyTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return whyRefused
	case errors.As(err, &cert), errors.As(err, &record), errors.As(err, &alert), errors.As(err, &host), errors.As(err, &unknown), errors.As(err, &invalid):
		return whyTLS
	}
	return whyNoAnswer
}

// send POSTs a delivery; it returns the HTTP status, "" or what failed (kept
// with the delivery) and, for a try without an answer, the log's word for it.
func (s *Service) send(ctx context.Context, d db.Delivery) (int, string, string) {
	h, ok, err := s.DB.WebhookByID(d.HookID)
	if err != nil { // it may well be there: the next try reads it again
		return 0, "webhook unreadable", whyDatabase
	}
	if !ok {
		return 0, "webhook removed", whyRemoved
	}
	if !h.Enabled {
		return 0, errDisabled, whyDisabled // turned off after this was queued: given up
	}
	// the webhook as it is now decides, not as it was when this was queued
	// (or first sent, for a redelivery): an engagement it no longer takes
	// gets nothing, and a webhook now on metadata is sent the cut
	body := []byte(d.Payload)
	if d.Event != EventPing {
		var p payload
		if err := json.Unmarshal(body, &p); err != nil || !h.Takes(p.Engagement) {
			return 0, errNotListed, whyNotListed
		}
		if !h.Full {
			body, _ = json.Marshal(p.meta(s.base()))
		}
	}
	box, err := s.Secrets()
	if err != nil {
		return 0, "secret: " + err.Error(), whySecret
	}
	sec, err := box.Decrypt(h.SecretEnc)
	if err != nil {
		return 0, "secret unreadable", whySecret
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err.Error(), whyAddress
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "YARS-Webhook")
	req.Header.Set("X-YARS-Event", d.Event)
	req.Header.Set("X-YARS-Delivery", strconv.FormatInt(d.ID, 10))
	if id := eventID(d.Payload); id != "" && !strings.ContainsAny(id, "\r\n") {
		req.Header.Set("X-YARS-Event-ID", id)
	}
	// the time of this try, not of the event: a late retry is still fresh
	ts := s.now().Unix()
	req.Header.Set("X-YARS-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-YARS-Signature", Sign(sec, ts, body))
	c := s.Client
	if c == nil {
		// the signed payload goes to the webhook's own address only
		c = outbound.Client(10 * time.Second)
	}
	resp, err := c.Do(req)
	if err != nil {
		var moved *outbound.Refused
		if errors.As(err, &moved) {
			return 0, moved.Error(), whyRedirect
		}
		why := noAnswer(err)
		return 0, why, why
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, resp.Status, "" // the status says it
	}
	return resp.StatusCode, "", ""
}

// Run sends due deliveries until stop closes: right after an event is
// queued, and every few seconds for retries. Each webhook with deliveries
// due gets a sender of its own, MaxSenders at most at once, so a slow or
// dead receiver holds no other webhook. On stop the requests under way are
// cut (their tries are not recorded) and Run returns once its senders have.
func (s *Service) Run(stop <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	var senders sync.WaitGroup
	defer senders.Wait()
	defer cancel()
	kick := s.kicks()
	t := time.NewTicker(poll)
	defer t.Stop()
	places := make(chan struct{}, MaxSenders)
	for {
		s.dispatch(ctx, &senders, places)
		select {
		case <-stop:
			return
		case <-kick:
		case <-t.C:
		}
	}
}

// dispatch starts a sender for each webhook with deliveries due that has
// none, while a place is free. A sender that ends wakes Run: a webhook that
// waited for a place, or a delivery queued while its sender was finishing,
// is taken at once.
func (s *Service) dispatch(ctx context.Context, senders *sync.WaitGroup, places chan struct{}) {
	hooks, err := s.DB.DueHooks(s.now())
	if err != nil {
		s.log().Error("webhooks: the due deliveries are not read", "err", err)
		return
	}
	for _, id := range hooks {
		l := s.hookLock(id)
		select {
		case places <- struct{}{}:
		default:
			return // every place is taken
		}
		if !l.TryLock() { // its sender, or RunDue, is at it
			<-places
			continue
		}
		senders.Add(1)
		go func() {
			defer senders.Done()
			_, err := s.drain(ctx, id)
			l.Unlock()
			<-places
			if err != nil {
				// unrecorded, it would stay due: this webhook waits for the
				// next pass
				s.log().Error("webhooks: sending stopped until the next pass", "webhook", id, "err", err)
				return
			}
			s.wake()
		}()
	}
}
