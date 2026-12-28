package web

import (
	"errors"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/webhook"
)

// hooksAdmin is Admin › Webhooks: the list, the add/edit form, the secret
// of a webhook just added (once) and the deliveries of the selected one.
type hooksAdmin struct {
	Rows     []hookRow
	Events   []option // the add/edit form's event choices
	Engs     []option // the add/edit form's engagement choices (IDs)
	Form     hookForm
	Secret   string // a new webhook's secret, shown once
	Selected int64  // the webhook whose deliveries are listed
	SelURL   string
	SelOn    bool // it is enabled: a test can be sent
	Log      []deliveryRow
}

type hookRow struct {
	ID                  int64
	URL, Events, Ending string
	Enabled             bool
	Last                string // last delivery: "204", "500 · retrying", "—"
	LastState           string // ok | pending | failed | ""
	LastAt              template.HTML
	Off                 string // why the server switched it off (the switch's title), else ""
	// what it is sent: "All engagements" or "2 engagements" (EngList, the
	// IDs, in the title), and "Full" or "Metadata"
	Sends, EngList, Payload string
}

type hookForm struct {
	ID      int64 // 0 = new
	URL     string
	Enabled bool
	Base    string // db.Webhook.Base of the webhook the form was read with
	Error   string
	// the engagements it takes (all of them, or Engs) and whether it is sent
	// the full payload; a new webhook starts with none and the metadata
	All, Full bool
	Engs      []string
}

// hookSends is how the table names what a webhook is sent: its engagements
// (the IDs apart, for the title) and its payload.
func hookSends(h db.Webhook) (string, string, string) {
	sends, list := "All engagements", ""
	if !h.AllEngs {
		sends, list = strconv.Itoa(len(h.Engs))+" engagements", strings.Join(h.Engs, ", ")
		if len(h.Engs) == 1 {
			sends = "1 engagement"
		}
	}
	payload := "Metadata"
	if h.Full {
		payload = "Full"
	}
	return sends, list, payload
}

// hookDetail is an audit row's detail of a webhook added or saved: its
// events, its engagements and its payload, IDs and names only.
func hookDetail(ev []string, sc webhook.Scope) string {
	engs, payload := strings.Join(sc.Engs, ", "), "metadata"
	if sc.All {
		engs = "all engagements"
	}
	if sc.Full {
		payload = "full"
	}
	return strings.Join(ev, ", ") + " · " + engs + " · " + payload
}

type deliveryRow struct {
	ID                          int64
	Event, State, Status, Tries string
	At                          template.HTML
	Error                       string
}

func (s *Server) routesAdminWebhooks(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/webhooks", s.adminOnly(s.hooksPage))
	mux.HandleFunc("POST /admin/webhooks", s.adminOnly(s.hookCreate))
	mux.HandleFunc("POST /admin/webhooks/{id}", s.adminOnly(s.hookUpdate))
	mux.HandleFunc("POST /admin/webhooks/{id}/toggle", s.adminOnly(s.hookToggle))
	mux.HandleFunc("POST /admin/webhooks/{id}/delete", s.adminOnly(s.hookDelete))
	mux.HandleFunc("POST /admin/webhooks/{id}/rotate", s.adminOnly(s.hookRotate))
	mux.HandleFunc("POST /admin/webhooks/{id}/test", s.adminOnly(s.hookTest))
	mux.HandleFunc("POST /admin/webhooks/deliveries/{id}/redeliver", s.adminOnly(s.hookRedeliver))
}

func deliveryStatus(d db.Delivery) string {
	st := "—"
	if d.Status > 0 {
		st = strconv.Itoa(d.Status)
	} else if d.Attempts > 0 {
		st = "no answer"
	}
	return st
}

// hooksFill fills the page; picked are the form's ticked events.
func (s *Server) hooksFill(p *page, sel int64, f hookForm, picked []string) error {
	d := s.Store.DB()
	hs, err := d.Webhooks()
	if err != nil {
		return err
	}
	last, err := d.LastDeliveries()
	if err != nil {
		return err
	}
	v := &p.Admin.Hooks
	for _, h := range hs {
		r := hookRow{ID: h.ID, URL: h.URL, Events: strings.Join(h.Events, " · "), Ending: "…" + h.Last4, Enabled: h.Enabled, Last: "—"}
		r.Sends, r.EngList, r.Payload = hookSends(h)
		if l, ok := last[h.ID]; ok {
			r.Last, r.LastState, r.LastAt = deliveryStatus(l), l.State, when(l.Created)
		}
		if !h.Enabled && h.Failures >= webhook.DisableAfter {
			r.Off = "Off after " + strconv.Itoa(h.Failures) + " failed deliveries"
		}
		v.Rows = append(v.Rows, r)
		if h.ID == sel {
			v.Selected, v.SelURL, v.SelOn = h.ID, h.URL, h.Enabled
		}
	}
	if v.Selected != 0 {
		l, err := d.Deliveries(v.Selected, 50)
		if err != nil {
			return err
		}
		for _, x := range l {
			code := "—" // the Error column says why there is none
			if x.Status > 0 {
				code = strconv.Itoa(x.Status)
			}
			tries := webhook.MaxTries
			if x.Event == webhook.EventPing {
				tries = 1 // a test is tried once
			}
			v.Log = append(v.Log, deliveryRow{ID: x.ID, Event: x.Event, At: when(x.Created), State: x.State, Status: code,
				Tries: strconv.Itoa(x.Attempts) + "/" + strconv.Itoa(tries), Error: x.Error})
		}
	}
	for _, e := range webhook.Events {
		v.Events = append(v.Events, option{Value: e, Label: e, On: slices.Contains(picked, e)})
	}
	ids, err := s.Store.EngagementIDs()
	if err != nil {
		return err
	}
	for _, id := range ids {
		v.Engs = append(v.Engs, option{Value: id, Label: id, On: slices.Contains(f.Engs, id)})
	}
	v.Form = f
	return nil
}

func hookID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// hookOf is the webhook the address names. Without one, or when it cannot be
// read, the request is answered and ok is false.
func (s *Server) hookOf(w http.ResponseWriter, r *http.Request) (h db.Webhook, ok bool) {
	id, ok := hookID(r)
	if !ok {
		http.NotFound(w, r)
		return h, false
	}
	h, ok, err := s.Store.DB().WebhookByID(id)
	if err != nil {
		s.fail(w, err)
	} else if !ok {
		http.NotFound(w, r)
	}
	return h, ok
}

func (s *Server) hooksPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sel, _ := strconv.ParseInt(q.Get("hook"), 10, 64)
	f, picked := hookForm{Enabled: true}, []string(nil)
	if id, _ := strconv.ParseInt(q.Get("edit"), 10, 64); id > 0 {
		h, ok, err := s.Store.DB().WebhookByID(id)
		if err != nil {
			s.fail(w, err)
			return
		}
		if ok {
			f, picked = hookForm{ID: h.ID, URL: h.URL, Enabled: h.Enabled, Base: h.Base(), All: h.AllEngs, Engs: h.Engs, Full: h.Full}, h.Events
		}
	}
	sec := s.flash.take(r, "webhook")
	w.Header().Set("Cache-Control", "no-store")
	s.adminPage(w, r, "webhooks", http.StatusOK, func(p *page) error {
		p.Admin.Hooks.Secret = sec
		return s.hooksFill(p, sel, f, picked)
	})
}

// hookInput reads the form's URL, events, engagements and payload. What is
// missing reads as the narrower choice: no All engagements, the metadata. An
// engagement must be one there is; the IDs are kept sorted, once each.
func (s *Server) hookInput(r *http.Request) (string, []string, webhook.Scope, string, error) {
	r.ParseForm()
	u := strings.TrimSpace(r.PostForm.Get("url"))
	var ev []string
	for _, e := range webhook.Events { // in the list's order
		if slices.Contains(r.PostForm["event"], e) {
			ev = append(ev, e)
		}
	}
	sc := webhook.Scope{All: r.PostForm.Get("all") == "1", Full: r.PostForm.Get("payload") == "full"}
	known, err := s.Store.EngagementIDs()
	if err != nil {
		return u, ev, sc, "", err
	}
	unknown := false
	for _, e := range r.PostForm["eng"] {
		switch {
		case !store.ValidID(e) || !slices.Contains(known, e):
			unknown = true
		case !slices.Contains(sc.Engs, e):
			sc.Engs = append(sc.Engs, e)
		}
	}
	slices.Sort(sc.Engs)
	switch {
	case webhook.ValidURL(u) != nil:
		return u, ev, sc, webhook.ValidURL(u).Error(), nil
	case webhook.ValidEvents(ev) != nil:
		return u, ev, sc, "Pick at least one event", nil
	case unknown:
		return u, ev, sc, "Unknown engagement", nil
	case webhook.ValidScope(sc) != nil:
		return u, ev, sc, "Pick an engagement or All engagements", nil
	}
	return u, ev, sc, "", nil
}

func (s *Server) hookCreate(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	url, ev, sc, msg, err := s.hookInput(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if msg != "" {
		s.adminPage(w, r, "webhooks", http.StatusBadRequest, func(p *page) error {
			return s.hooksFill(p, 0, hookForm{URL: url, Enabled: true, Error: msg, All: sc.All, Engs: sc.Engs, Full: sc.Full}, ev)
		})
		return
	}
	id, sec, err := s.Webhooks.Create(url, ev, sc, u.Username, db.Line{Actor: u.Username, Action: "webhook.add", Target: url, Detail: hookDetail(ev, sc)})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.startHooks()
	// POST-redirect-GET: a reload doesn't add a second webhook; the page
	// after the redirect shows the secret once
	s.flash.put(r, "webhook", sec)
	http.Redirect(w, r, "/admin/webhooks?hook="+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

// hookUpdate saves the edit form. A webhook that was changed or switched off
// meanwhile is not written over: 409, with what was typed on top of it.
func (s *Server) hookUpdate(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	was, ok := s.hookOf(w, r)
	if !ok {
		return
	}
	id := was.ID
	url, ev, sc, msg, err := s.hookInput(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	on, base := r.PostForm.Get("enabled") == "1", r.PostForm.Get("base")
	refuse := func(status int, base, msg string) {
		s.adminPage(w, r, "webhooks", status, func(p *page) error {
			return s.hooksFill(p, id, hookForm{ID: id, URL: url, Enabled: on, Base: base, Error: msg, All: sc.All, Engs: sc.Engs, Full: sc.Full}, ev)
		})
	}
	if msg != "" {
		refuse(http.StatusBadRequest, base, msg)
		return
	}
	h := db.Webhook{ID: id, URL: url, Events: ev, Enabled: on, AllEngs: sc.All, Engs: sc.Engs, Full: sc.Full}
	err = s.Store.UpdateWebhook(h, base, hookDetail(ev, sc), u)
	switch {
	case err == nil:
		http.Redirect(w, r, "/admin/webhooks?hook="+strconv.FormatInt(id, 10), http.StatusSeeOther)
	case errors.Is(err, store.ErrConflict):
		if now, ok := s.hookOf(w, r); ok { // the next save writes
			refuse(http.StatusConflict, now.Base(), "The webhook changed since you read it")
		}
	default:
		s.fail(w, err)
	}
}

// hookToggle turns a webhook on (on=1) or off: the form sends the state it was
// pressed for, so that two presses of Off from two pages are still off.
func (s *Server) hookToggle(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hookOf(w, r)
	if !ok {
		return
	}
	if err := s.Store.SetWebhookEnabled(h, r.PostFormValue("on") == "1", auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/webhooks", http.StatusSeeOther)
}

func (s *Server) hookDelete(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hookOf(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteWebhook(h, auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/webhooks", http.StatusSeeOther)
}

// hookRotate gives a webhook a new secret, shown once on the page after the
// redirect as a new webhook's is: never in the address, the answer, the
// audit log or a log line.
func (s *Server) hookRotate(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	h, ok := s.hookOf(w, r)
	if !ok {
		return
	}
	sec, err := s.Webhooks.Rotate(h.ID, db.Line{Actor: u.Username, Action: "webhook.rotate", Target: h.URL})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.flash.put(r, "webhook", sec)
	http.Redirect(w, r, "/admin/webhooks?hook="+strconv.FormatInt(h.ID, 10), http.StatusSeeOther)
}

// hookTest queues a test delivery (event ping) for a webhook that is on; the
// Deliveries table shows how it went.
func (s *Server) hookTest(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	h, ok := s.hookOf(w, r)
	if !ok {
		return
	}
	sent, err := s.Webhooks.Ping(h.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if sent {
		s.startHooks()
		s.audit(u.Username, "webhook.test", h.URL, "")
	}
	http.Redirect(w, r, "/admin/webhooks?hook="+strconv.FormatInt(h.ID, 10), http.StatusSeeOther)
}

func (s *Server) hookRedeliver(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	id, ok := hookID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	x, err := s.Store.DB().Delivery(id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Webhooks.Redeliver(id); err != nil {
		s.fail(w, err)
		return
	}
	s.startHooks()
	s.audit(u.Username, "webhook.redeliver", strconv.FormatInt(x.HookID, 10), x.Event)
	http.Redirect(w, r, "/admin/webhooks?hook="+strconv.FormatInt(x.HookID, 10), http.StatusSeeOther)
}
