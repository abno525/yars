package web

import (
	"cmp"
	"errors"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/notify"
	"github.com/abno525/yars/internal/secret"
	"github.com/abno525/yars/internal/store"
)

// settingsView is the account's own settings page and the New token page.
type settingsView struct {
	Tokens   []tokenRow
	Conns    []connRow
	Notify   []notifyRow
	Channels []option
	Themes   []option
	Keys     []option // keyboard shortcuts On / Off
	Email    string   // the account's, or the one a refused save sent
	// what failed, per panel ("" = nothing)
	AccountErr, PasswordErr, ConnErr string
	Saved                            string    // the panel whose save led here, said once
	Token                            tokenForm // the New token page
	NewToken                         string    // a token just created, shown once
	Factor                           factorView
	// About: the running build ("—" when unknown) and where its source is
	// ("" = no link)
	Version, Source string
}

// tokenRow is one token in a list: what it can do, never its secret.
type tokenRow struct {
	ID                                   int64
	User, Name, Kind, Can, Where, Ending string
	Last4                                string // Ending as its Revoke sends it
	// the day it ends and the minute it was last used ("never" for none),
	// the day it was made (timeEl)
	Expires, LastUsed, Created template.HTML
	ExpireSoon                 string
}

type connRow struct {
	Service, Label, Host, Ending string
	Created                      template.HTML
	Has, Broken                  bool
}

type notifyRow struct {
	Event, Label string
	Cells        []option // Value "<event>.<channel>", On = chosen
}

// tokenForm is the New token form; the created token is shown on Settings, one
// of an MCP account on Admin › Users.
type tokenForm struct {
	For                               config.User // whose token it makes
	Name, Kind, Access, Engs, Expires string
	Actions, EngOpts                  []option
	Error                             string
	MCPURL, GitURL                    string
}

var tokenActionLabels = map[string]string{"create": "Create findings", "edit": "Edit findings", "comment": "Comment and resolve",
	"submit": "Submit findings", "sign_off": "Sign off findings", "approve": "Approve findings",
	"status": "Change status", "reviewers": "Assign reviewers", "checks": "Run checks", "export": "Export reports",
	"engagements": "Create engagements"}

// tokenActionNames are the token actions as a token list names them, short.
var tokenActionNames = map[string]string{"create": "create", "edit": "edit", "comment": "comment", "submit": "submit", "sign_off": "sign off",
	"approve": "approve", "status": "status", "reviewers": "reviewers", "checks": "checks", "export": "export", "engagements": "engagements"}

// tokenActions are the actions a new token can be given: db.TokenActions,
// less Assign reviewers, Submit and Sign off in the simple workflow.
func (s *Server) tokenActions() []string {
	if s.flow().Simple {
		return slices.DeleteFunc(slices.Clone(db.TokenActions), func(a string) bool { return slices.Contains(db.ReviewActions, a) })
	}
	return db.TokenActions
}

// tokenActionLabel is a token action's label on the form and the docs page:
// approve is Complete findings in the simple workflow.
func (s *Server) tokenActionLabel(a string) string {
	if a == "approve" && s.flow().Simple {
		return "Complete findings"
	}
	return tokenActionLabels[a]
}

// tokenCan is what a stored token's list says it may do: all actions, read
// only, or its actions' short names in db.TokenActions' order (a name the
// list does not know as it is stored).
func tokenCan(t db.TokenInfo, simple bool) string {
	switch {
	case t.Kind == db.TokenGit, t.ReadOnly(): // Git only reads, whatever an old token was given
		return "read only"
	case slices.Contains(t.Scopes, db.ScopeAll):
		return "all actions"
	}
	var names []string
	for _, a := range db.TokenActions {
		if !slices.Contains(t.Scopes, a) {
			continue
		}
		n := tokenActionNames[a]
		if a == "approve" && simple {
			n = "complete"
		}
		names = append(names, n)
	}
	for _, a := range t.Scopes {
		if !slices.Contains(db.TokenActions, a) && a != db.ScopeRead {
			names = append(names, a)
		}
	}
	return strings.Join(names, ", ")
}

// Connections: outside services a user can keep a personal key for.
var connServices = []option{{Value: "confluence", Label: "Confluence"}, {Value: "jira", Label: "Jira"}}

// Notification channels; email only when the server sends mail (SMTP and
// base_url are set: config.MailOn, which the mailer asks too).
var notifyChannels = []option{{Value: "app", Label: "In app"}, {Value: "email", Label: "Email"}}

func (s *Server) channels() []option {
	if s.conf().MailOn() {
		return notifyChannels
	}
	return notifyChannels[:1]
}

func (s *Server) routesSettings(mux *http.ServeMux) {
	mux.HandleFunc("GET /settings", s.settingsPage)
	mux.HandleFunc("POST /settings/account", s.settingsAccount)
	mux.HandleFunc("POST /settings/password", s.settingsPassword)
	mux.HandleFunc("POST /settings/prefs", s.settingsPrefs)
	s.routesTwoFactor(mux)
	own := func(h tokenHandler) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { h(w, r, auth.UserFrom(r.Context())) }
	}
	mux.HandleFunc("GET /settings/tokens/new", own(s.tokenNewPage))
	mux.HandleFunc("POST /settings/tokens/new", own(s.tokenCreate))
	mux.HandleFunc("POST /settings/tokens/{id}/revoke", s.tokenRevoke)
	mux.HandleFunc("POST /settings/connections", s.connSave)
	mux.HandleFunc("POST /settings/connections/{service}/remove", s.connRemove)
	mux.HandleFunc("POST /settings/notifications", s.notifySave)
}

// secrets is the box that encrypts stored keys (the data directory's key
// file, created on first use).
func (s *Server) secrets() (*secret.Box, error) {
	s.secretMu.Lock()
	defer s.secretMu.Unlock()
	if s.Secret == nil {
		b, err := secret.Open(s.Store.Repo().Dir)
		if err != nil {
			return nil, err
		}
		s.Secret = b
	}
	return s.Secret, nil
}

// tokenRowOf describes a stored token for a list (simple: the simple
// workflow names approve complete).
func tokenRowOf(t db.TokenInfo, now time.Time, simple bool) tokenRow {
	r := tokenRow{ID: t.ID, User: t.User, Name: t.Name, Kind: strings.ToUpper(t.Kind), Ending: "…" + t.Last4, Last4: t.Last4,
		Expires: "never", LastUsed: "never", Created: day(t.Created), Can: tokenCan(t, simple)}
	if t.Kind == db.TokenGit {
		r.Kind = "Git"
	}
	if r.Name == "" {
		r.Name = "—"
	}
	r.Where = "all engagements"
	if t.Restricted() {
		r.Where = strings.Join(t.Engagements, ", ")
	}
	if t.Expires != "" {
		r.Expires = day(t.Expires)
		if exp, err := time.Parse(time.RFC3339, t.Expires); err == nil {
			switch {
			case !exp.After(now):
				r.ExpireSoon = "Expired"
			case exp.Sub(now) < notify.TokenSoon: // when its owner is told
				r.ExpireSoon = "Expires soon"
			}
		}
	}
	if t.LastUsed != "" {
		r.LastUsed = when(t.LastUsed)
	}
	return r
}

// settingsBase is the settings page's data for the request's user.
func (s *Server) settingsBase(r *http.Request) (*page, error) {
	p, err := s.base(r, "")
	if err != nil {
		return nil, err
	}
	p.Nav = "settings"
	u, d := p.User, s.Store.DB()
	p.Settings.Email = u.Email
	if p.Settings.Factor, err = s.factorState(u); err != nil {
		return nil, err
	}
	now := time.Now()
	tokens, err := s.Tokens.ListFor(u.Username)
	if err != nil {
		return nil, err
	}
	for _, t := range tokens {
		p.Settings.Tokens = append(p.Settings.Tokens, tokenRowOf(t, now, s.flow().Simple))
	}
	conns, err := d.Connections(u.Username)
	if err != nil {
		return nil, err
	}
	// a row per service host of the destinations, then stored keys for no
	// destination (or for no host: never sent), which can only be removed
	keys := s.connKeys()
	for _, c := range conns {
		if !slices.Contains(keys, c.Service) {
			keys = append(keys, c.Service)
		}
	}
	for _, k := range keys {
		sv, host, _ := strings.Cut(k, "@")
		c := connRow{Service: k, Label: sv, Host: host}
		if i := slices.IndexFunc(connServices, func(o option) bool { return o.Value == sv }); i >= 0 {
			c.Label = connServices[i].Label
		}
		if c.Host == "" {
			c.Host = "—"
		}
		if i := slices.IndexFunc(conns, func(c db.Connection) bool { return c.Service == k }); i >= 0 {
			c.Has, c.Created = true, day(conns[i].Created)
			c.Ending, c.Broken = s.keyEnding(u.Username, k)
		}
		p.Settings.Conns = append(p.Settings.Conns, c)
	}
	prefs, err := d.NotifyChoices(u.Username, notify.Keys())
	if err != nil {
		return nil, err
	}
	p.Settings.Channels = s.channels()
	for _, ev := range notify.EventsFor(s.flow().Simple) {
		row := notifyRow{Event: ev.Key, Label: ev.Label}
		for _, ch := range p.Settings.Channels {
			row.Cells = append(row.Cells, option{Value: ev.Key + "." + ch.Value, Label: ch.Label, On: slices.Contains(prefs[ev.Key], ch.Value)})
		}
		p.Settings.Notify = append(p.Settings.Notify, row)
	}
	for _, th := range []option{{Value: "light", Label: "Light"}, {Value: "dark", Label: "Dark"}, {Value: "system", Label: "System"}} {
		th.On = th.Value == u.Theme || (th.Value == "system" && u.Theme == "")
		p.Settings.Themes = append(p.Settings.Themes, th)
	}
	p.Settings.Keys = []option{{Value: "on", Label: "On", On: !u.KeysOff}, {Value: "off", Label: "Off", On: u.KeysOff}}
	p.Settings.Version = cmp.Or(s.Version, "—")
	// only a web address is a link: the template would print a placeholder
	// for any other scheme
	if strings.HasPrefix(s.Source, "https://") || strings.HasPrefix(s.Source, "http://") {
		p.Settings.Source = s.Source
	}
	return p, nil
}

// keyEnding decrypts a stored personal key to show its last characters;
// broken reports a key that can't be decrypted (another server's key file).
func (s *Server) keyEnding(user, service string) (string, bool) {
	enc, ok, err := s.Store.DB().Connection(user, service)
	if err != nil || !ok {
		return "", true
	}
	box, err := s.secrets()
	if err != nil {
		return "", true
	}
	plain, err := box.Decrypt(enc)
	if err != nil {
		return "", true
	}
	return ending(plain), false
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	p, err := s.settingsBase(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Settings.Saved = s.justSaved(r)
	p.Settings.NewToken = s.flash.take(r, "token")
	p.Settings.Factor.Codes = s.flash.take(r, "recovery")
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, "settings.html", p)
}

// settingsError shows the settings page again with a panel's error.
func (s *Server) settingsError(w http.ResponseWriter, r *http.Request, set func(*settingsView)) {
	p, err := s.settingsBase(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	set(&p.Settings)
	s.renderStatus(w, http.StatusBadRequest, "settings.html", p)
}

func (s *Server) settingsAccount(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	email := strings.TrimSpace(r.FormValue("email"))
	if msg := emailProblem(email); msg != "" {
		s.settingsError(w, r, func(v *settingsView) { v.AccountErr, v.Email = msg, email })
		return
	}
	if err := s.Store.SetOwnEmail(email, u); errors.Is(err, db.ErrEmailTaken) {
		s.settingsError(w, r, func(v *settingsView) { v.AccountErr, v.Email = "Email used by another account", email })
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	s.backSaved(w, r, "/settings", "account")
}

func (s *Server) settingsPassword(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	msg := ""
	if err := s.Auth.Confirm(r, r.FormValue("current")); err != nil {
		var ok bool
		if msg, ok = s.notConfirmed(w, r, err, "Current password is wrong"); !ok {
			return
		}
	} else {
		msg = passwordProblem(r.FormValue("new"), r.FormValue("repeat"))
	}
	if msg != "" {
		s.settingsError(w, r, func(v *settingsView) { v.PasswordErr = msg })
		return
	}
	hash, err := auth.HashPassword(r.FormValue("new"))
	if err != nil {
		s.fail(w, err)
		return
	}
	// every session of the account ends; this browser signs in again
	err = s.Store.SetOwnPassword(hash, u)
	if errors.Is(err, db.ErrAccountChanged) { // reset meanwhile
		s.settingsError(w, r, func(v *settingsView) { v.PasswordErr = "Current password is wrong" })
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.flash.putFor(s.signInAgain(w, u, hash), savedAt("/settings"), "password")
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// settingsPrefs saves the Preferences panel: the theme and the keyboard
// shortcuts (a form without one of them leaves it as it is). Both are
// checked before either is stored.
func (s *Server) settingsPrefs(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	t, setTheme := r.Form.Get("theme"), r.Form.Has("theme")
	if t == "system" {
		t = ""
	}
	if setTheme && !slices.Contains(db.Themes, t) {
		http.Error(w, "theme must be light, dark or system", http.StatusBadRequest)
		return
	}
	keys, setKeys := r.Form.Get("keys"), r.Form.Has("keys")
	if setKeys && keys != "on" && keys != "off" {
		http.Error(w, "keyboard shortcuts must be on or off", http.StatusBadRequest)
		return
	}
	if setTheme {
		if err := s.Store.DB().SetTheme(u.Username, t); err != nil {
			s.fail(w, err)
			return
		}
	}
	if setKeys {
		if err := s.Store.DB().SetKeysOff(u.Username, keys == "off"); err != nil {
			s.fail(w, err)
			return
		}
	}
	s.backSaved(w, r, "/settings", "prefs")
}

// tokenHandler answers for the New token form of the account whose token it is:
// the signed-in one, or an MCP account an admin makes a token for.
type tokenHandler func(w http.ResponseWriter, r *http.Request, whose config.User)

// tokenBase is the New token page's common data: it belongs to Settings, and
// for an MCP account to Admin.
func (s *Server) tokenBase(r *http.Request, whose config.User) (*page, error) {
	p, err := s.base(r, "")
	if err != nil {
		return nil, err
	}
	p.Nav = "settings"
	if whose.MCP {
		p.Nav = "admin"
	}
	return p, nil
}

// tokenEngs are the engagements a token of whose can be limited to: those the
// account sees, archived ones included, less those that maker does not see. An
// admin without an engagement's name does not learn it from an MCP account.
func (s *Server) tokenEngs(maker, whose config.User) ([]store.Engagement, error) {
	vis, err := s.Store.Visible(whose)
	if err != nil {
		return nil, err
	}
	seen, err := s.Index.EngagementsFor(vis)
	if err != nil {
		return nil, err
	}
	if vis, err = s.Store.Visible(maker); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(seen, func(e store.Engagement) bool { return !vis.Has(e.ID) }), nil
}

// tokenFormFor fills the New token form's choices: the actions, and the
// engagements (tokenEngs).
func (s *Server) tokenFormFor(r *http.Request, p *page, f tokenForm, seen []store.Engagement, picked []string) {
	f.Actions = nil
	for _, a := range s.tokenActions() {
		f.Actions = append(f.Actions, option{Value: a, Label: s.tokenActionLabel(a), On: slices.Contains(picked, a)})
	}
	f.EngOpts = nil
	engs := r.Form["eng"]
	for _, e := range seen {
		f.EngOpts = append(f.EngOpts, option{Value: e.ID, Label: e.Name, Muted: e.Archived, On: slices.Contains(engs, e.ID)})
	}
	f.MCPURL = s.gitBase(r) + "/mcp"
	f.GitURL = s.gitBase(r) + "/git/e/"
	p.Settings.Token = f
}

func (s *Server) tokenNewPage(w http.ResponseWriter, r *http.Request, whose config.User) {
	p, err := s.tokenBase(r, whose)
	if err != nil {
		s.fail(w, err)
		return
	}
	engs, err := s.tokenEngs(p.User, whose)
	if err != nil {
		s.fail(w, err)
		return
	}
	r.ParseForm()
	s.tokenFormFor(r, p, tokenForm{For: whose, Kind: db.TokenMCP, Access: "read", Engs: "all", Expires: "90"}, engs, nil)
	s.render(w, "token_new.html", p)
}

// tokenCreate makes a scoped token of the account whose and shows its secret
// once. The form carries the password of the one who makes it.
func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request, whose config.User) {
	p, err := s.tokenBase(r, whose)
	if err != nil {
		s.fail(w, err)
		return
	}
	r.ParseForm()
	f := tokenForm{For: whose, Name: strings.TrimSpace(r.FormValue("name")), Kind: r.FormValue("kind"), Access: r.FormValue("access"),
		Engs: r.FormValue("engs"), Expires: r.FormValue("expires")}
	if f.Kind == db.TokenGit {
		f.Access = "read" // a clone is for reading, and the page has Access off
	}
	spec := db.TokenSpec{Name: f.Name, Kind: f.Kind}
	var picked []string
	for _, a := range s.tokenActions() { // in the list's order; a hidden one is not taken
		if slices.Contains(r.Form["action"], a) {
			picked = append(picked, a)
		}
	}
	engs, err := s.tokenEngs(p.User, whose)
	if err != nil {
		s.fail(w, err)
		return
	}
	switch {
	case f.Name == "":
		f.Error = "Name is required"
	case utf8.RuneCountInString(f.Name) > db.MaxTokenName:
		f.Error = "Name: at most " + strconv.Itoa(db.MaxTokenName) + " characters"
	case f.Kind != db.TokenMCP && f.Kind != db.TokenGit:
		f.Error = "Use for: MCP or Git"
	case f.Access == "read" && f.Kind != db.TokenGit && len(picked) > 0: // what is ticked was meant
		f.Error = "Actions are ticked: pick Selected actions"
	case f.Access == "read":
		spec.Scopes = []string{db.ScopeRead}
	case f.Access == "actions" && len(picked) > 0:
		spec.Scopes = picked
	default:
		f.Error = "Pick at least one action"
	}
	if f.Error == "" {
		switch f.Engs {
		case "all":
			if len(r.Form["eng"]) > 0 {
				f.Error = "Engagements are ticked: pick Selected"
			}
		case "selected":
			for _, e := range r.Form["eng"] {
				if !slices.ContainsFunc(engs, func(x store.Engagement) bool { return x.ID == e }) {
					f.Error = "Unknown engagement " + e
					break
				}
				if !slices.Contains(spec.Engagements, e) {
					spec.Engagements = append(spec.Engagements, e)
				}
			}
			if f.Error == "" && len(spec.Engagements) == 0 {
				f.Error = "Pick at least one engagement"
			}
		default:
			f.Error = "Engagements: all or selected"
		}
	}
	if f.Error == "" {
		switch f.Expires {
		case "never":
		case "30", "90", "365":
			n, _ := strconv.Atoi(f.Expires)
			spec.Expires = time.Now().Add(time.Duration(n) * 24 * time.Hour).UTC().Format(time.RFC3339)
		default:
			f.Error = "Expires: 30 days, 90 days, 1 year or never"
		}
	}
	// The signed-in account's password, asked last: a session alone (a stolen
	// one) makes no token, and a mistake in the form costs no login attempt. It
	// is a login check (Auth.Confirm counts it towards the lockout), so the
	// form is no unlimited oracle for the password. It never goes back into
	// the form.
	if f.Error == "" {
		if pw := r.PostFormValue("password"); pw == "" {
			f.Error = "Password is wrong"
		} else if err := s.Auth.Confirm(r, pw); err != nil {
			var ok bool
			if f.Error, ok = s.notConfirmed(w, r, err, "Password is wrong"); !ok {
				return
			}
		}
	}
	if f.Error != "" {
		s.tokenFormFor(r, p, f, engs, picked)
		s.renderStatus(w, http.StatusBadRequest, "token_new.html", p)
		return
	}
	tok, _, err := s.Tokens.Create(p.User.Username, whose.Username, spec)
	if err != nil {
		s.fail(w, err)
		return
	}
	// POST-redirect-GET: a reload doesn't make a second token; the list
	// shows the secret once
	if whose.MCP {
		s.flash.put(r, "mcptoken", whose.Username+" "+tok)
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
		return
	}
	s.flash.put(r, "token", tok)
	http.Redirect(w, r, "/settings#tokens", http.StatusSeeOther)
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	s.revokeToken(w, r, auth.UserFrom(r.Context()).Username, "/settings")
}

// connKeys are the service hosts a personal key can be kept for: those of
// the destinations ("jira@firm.atlassian.net").
func (s *Server) connKeys() []string {
	es, _ := s.exporters()
	var keys []string
	for _, ex := range es {
		if k := ex.KeyName(); k != "" && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// connSave stores the user's personal key for a service host, encrypted.
func (s *Server) connSave(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	sv, key := r.FormValue("service"), strings.TrimSpace(r.FormValue("key"))
	if !slices.Contains(s.connKeys(), sv) || key == "" {
		s.settingsError(w, r, func(v *settingsView) { v.ConnErr = "Service and key are required" })
		return
	}
	box, err := s.secrets()
	if err != nil {
		s.fail(w, err)
		return
	}
	enc, err := box.Encrypt(key)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.SetOwnKey(sv, enc, ending(key), u); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (s *Server) connRemove(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	sv := r.PathValue("service")
	if _, ok, err := s.Store.DB().Connection(u.Username, sv); err != nil {
		s.fail(w, err)
		return
	} else if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.Store.DeleteOwnKey(sv, u); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// notifySave replaces the user's notification choices with the ticked ones.
func (s *Server) notifySave(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	r.ParseForm()
	d := s.Store.DB()
	// only the events and channels on the page: a hidden email choice, or an
	// event the simple workflow does not list, is kept
	var cs []db.NotifyChoice
	for _, ev := range notify.EventsFor(s.flow().Simple) {
		for _, ch := range s.channels() {
			cs = append(cs, db.NotifyChoice{Event: ev.Key, Channel: ch.Value, On: slices.Contains(r.PostForm["n"], ev.Key+"."+ch.Value)})
		}
	}
	if err := d.SetNotifyChoices(u.Username, cs); err != nil {
		s.fail(w, err)
		return
	}
	s.backSaved(w, r, "/settings", "notifications")
}
