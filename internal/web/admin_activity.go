package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
)

// activityAdmin is Admin › Activity: the audit log (filtered, a page at a
// time) and the signed-in sessions, each revocable; Tokens (its own tab)
// lists every API token.
type activityAdmin struct {
	Rows              []db.AuditEntry
	Actors, Actions   []option
	Actor, Action     string
	Total             int
	Range, Prev, Next string // "1–50 of 128" and the page links ("" = none)
	Sessions          []sessionRow
	Tokens            []tokenRow
}

type sessionRow struct {
	ID, User, Created, LastSeen string
	Self                        bool
}

// auditGroups are the Action filter's choices (an action or its group): every
// kind of event the program writes is under one.
var auditGroups = []option{{Value: "login", Label: "Sign-in"}, {Value: "user", Label: "Users"}, {Value: "token", Label: "Tokens"},
	{Value: "eng", Label: "Engagements"}, {Value: "finding", Label: "Findings"}, {Value: "attachment", Label: "Attachments"},
	{Value: "check", Label: "Checks"}, {Value: "ai", Label: "AI"}, {Value: "chat", Label: "Chat"}, {Value: "export", Label: "Export"},
	{Value: "mcp", Label: "MCP"}, {Value: "settings", Label: "Settings"}, {Value: "rules", Label: "Rules"}, {Value: "webhook", Label: "Webhooks"},
	{Value: "connection", Label: "Connections"}, {Value: "session", Label: "Sessions"}, {Value: "backup", Label: "Backup"},
	{Value: "restore", Label: "Restore"}, {Value: "retention", Label: "Prune"}, {Value: "system", Label: "System"}}

const auditPage = 50

func (s *Server) routesAdminActivity(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/activity", s.adminOnly(s.activityPage))
	mux.HandleFunc("GET /admin/tokens", s.adminOnly(s.tokensPage))
	mux.HandleFunc("POST /admin/activity/sessions/{id}/revoke", s.adminOnly(s.sessionRevoke))
	mux.HandleFunc("POST /admin/activity/tokens/{id}/revoke", s.adminOnly(s.adminTokenRevoke))
}

func (s *Server) activityPage(w http.ResponseWriter, r *http.Request) {
	s.adminPage(w, r, "activity", http.StatusOK, func(p *page) error {
		q := r.URL.Query()
		v := activityAdmin{Actor: q.Get("actor"), Action: q.Get("action")}
		off, _ := strconv.Atoi(q.Get("offset"))
		off = max(off, 0)
		d := s.Store.DB()
		var err error
		if v.Rows, v.Total, err = d.AuditQuery(db.AuditFilter{Actor: v.Actor, Action: v.Action, Limit: auditPage, Offset: off}); err != nil {
			return err
		}
		sees, err := s.Store.SeenBy(p.User)
		if err != nil {
			return err
		}
		for i := range v.Rows {
			v.Rows[i] = auditSeenBy(v.Rows[i], sees)
			v.Rows[i].TS = serverWhen(v.Rows[i].TS) // the audit log's page: the server's zone
			if a := v.Rows[i].Action; a == "user.disable" || a == "user.enable" {
				// rows stored before 4f1a92d carry the disabled flag ("on" for
				// user.disable), which reads backwards: the action says it
				v.Rows[i].Detail = ""
			}
		}
		actors, err := d.AuditActors()
		if err != nil {
			return err
		}
		for _, a := range actors {
			v.Actors = append(v.Actors, option{Value: a, Label: a, On: a == v.Actor})
		}
		for _, g := range auditGroups {
			g.On = g.Value == v.Action
			v.Actions = append(v.Actions, g)
		}
		page := func(o int) string {
			u := url.Values{}
			if v.Actor != "" {
				u.Set("actor", v.Actor)
			}
			if v.Action != "" {
				u.Set("action", v.Action)
			}
			if o > 0 {
				u.Set("offset", strconv.Itoa(o))
			}
			if e := u.Encode(); e != "" {
				return "/admin/activity?" + e
			}
			return "/admin/activity"
		}
		if len(v.Rows) > 0 {
			v.Range = strconv.Itoa(off+1) + "–" + strconv.Itoa(off+len(v.Rows)) + " of " + strconv.Itoa(v.Total)
		} else { // no line, or an address past the last page
			v.Range = "0 of " + strconv.Itoa(v.Total)
		}
		if off > 0 {
			v.Prev = page(max(off-auditPage, 0))
		}
		if off+auditPage < v.Total {
			v.Next = page(off + auditPage)
		}
		ss, err := d.Sessions()
		if err != nil {
			return err
		}
		for _, x := range ss {
			v.Sessions = append(v.Sessions, sessionRow{ID: x.ID, User: x.User, Created: serverWhen(x.Created), LastSeen: serverWhen(x.LastSeen)})
		}
		p.Admin.Activity = v
		return nil
	})
}

// tokensPage is Admin › Tokens: every API token, each revocable.
func (s *Server) tokensPage(w http.ResponseWriter, r *http.Request) {
	s.adminPage(w, r, "tokens", http.StatusOK, func(p *page) error {
		now := time.Now()
		tokens, err := s.Tokens.List()
		if err != nil {
			return err
		}
		for _, t := range tokens {
			p.Admin.Activity.Tokens = append(p.Admin.Activity.Tokens, tokenRowOf(t, now, s.flow().Simple))
		}
		return nil
	})
}

func (s *Server) sessionRevoke(w http.ResponseWriter, r *http.Request) {
	user, created, err := s.Store.DB().DeleteSessionID(r.PathValue("id"))
	if errors.Is(err, db.ErrNoSession) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.audit(auth.UserFrom(r.Context()).Username, "session.revoke", user, "signed in "+created)
	http.Redirect(w, r, "/admin/activity#sessions", http.StatusSeeOther)
}

func (s *Server) adminTokenRevoke(w http.ResponseWriter, r *http.Request) {
	s.revokeToken(w, r, "", "/admin/tokens")
}

// revokeToken ends the token of the row whose Revoke was pressed, one of owner
// ("" = anybody's), and goes to. The form names its ending: the number can be a
// newer token's by now, so one without the ending ends none.
func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request, owner, to string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	last4 := r.PostFormValue("ending")
	if err != nil || !r.PostForm.Has("ending") {
		http.NotFound(w, r)
		return
	}
	err = s.Tokens.RevokeID(auth.UserFrom(r.Context()).Username, id, owner, last4)
	if errors.Is(err, db.ErrNoToken) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}
