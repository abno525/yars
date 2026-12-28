package web

import (
	"crypto/rand"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// usersAdmin is Admin › Users: every account with its role, flags and
// tokens, the Add user form, and a secret shown once.
type usersAdmin struct {
	Rows   []userRow
	Roles  []string
	Once   *shownOnce
	Error  string // of a row's button
	Form   url.Values
	AddErr string // of Add user
	// Require two-factor login
	Factor    []option
	FactorErr string
	Sight     []option // Admins see every engagement
}

type userRow struct {
	config.User
	Tokens    int
	Self      bool
	CreatedOn template.HTML // the day the account was made (timeEl)
	// Locked: locked out of password logins until ("15:04 UTC": it is a
	// button's title, which holds no element); "" = not
	Locked string
}

// Under is the line under the account's name.
func (u userRow) Under() string {
	switch {
	case u.MCP && u.Email != "":
		return "MCP account · " + u.Email
	case u.MCP:
		return "MCP account"
	}
	return u.Email
}

// shownOnce is a secret of User, shown on this one page: a temporary password,
// or the token of an MCP account. ID is the element that Copy copies.
type shownOnce struct{ Title, ID, User, Secret string }

func tempPassword(user, pw string) *shownOnce {
	return &shownOnce{Title: "Temporary password", ID: "temp-pw", User: user, Secret: pw}
}

// notForMCP says db.ErrMCPAccount on the page.
const notForMCP = "An MCP account has no password and no admin flag"

func (s *Server) routesAdminUsers(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/users", s.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		var v usersAdmin
		if user, tok, ok := strings.Cut(s.flash.take(r, "mcptoken"), " "); ok {
			w.Header().Set("Cache-Control", "no-store")
			v.Once = &shownOnce{Title: "Token", ID: "new-token", User: user, Secret: tok}
		}
		s.usersPage(w, r, http.StatusOK, v)
	}))
	mux.HandleFunc("POST /admin/users", s.adminOnly(s.userAdd))
	mux.HandleFunc("POST /admin/users/two-factor", s.adminOnly(s.factorRuleSave))
	mux.HandleFunc("POST /admin/users/admin-sight", s.adminOnly(s.adminSightSave))
	mux.HandleFunc("POST /admin/users/{name}/role", s.adminOnly(s.userRole))
	mux.HandleFunc("POST /admin/users/{name}/admin", s.adminOnly(s.userAdmin))
	mux.HandleFunc("POST /admin/users/{name}/disabled", s.adminOnly(s.userDisabled))
	mux.HandleFunc("POST /admin/users/{name}/reset", s.adminOnly(s.userReset))
	mux.HandleFunc("POST /admin/users/{name}/unlock", s.adminOnly(s.userUnlock))
	mux.HandleFunc("POST /admin/users/{name}/two-factor/reset", s.adminOnly(s.userFactorReset))
	mux.HandleFunc("GET /admin/users/{name}/tokens/new", s.adminOnly(s.forMCP(s.tokenNewPage)))
	mux.HandleFunc("POST /admin/users/{name}/tokens/new", s.adminOnly(s.forMCP(s.tokenCreate)))
}

// forMCP is h for the MCP account in the path. Everybody else makes their own
// tokens: one an admin made would write under another person's name.
func (s *Server) forMCP(h tokenHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.target(w, r)
		if !ok {
			return
		}
		if !u.MCP {
			http.NotFound(w, r)
			return
		}
		h(w, r, u)
	}
}

// userFactorReset turns another account's second factor off (a lost phone):
// its sessions end and its password alone logs in again. One's own is turned
// off in Settings, with a code.
func (s *Server) userFactorReset(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	actor := auth.UserFrom(r.Context())
	if u.Username == actor.Username {
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{Error: "Your own: in Settings"})
		return
	}
	if err := s.Store.ResetAccountTwoFactor(u.Username, actor); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

// userUnlock ends the account's login lockout.
func (s *Server) userUnlock(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	if err := s.Store.UnlockAccount(u.Username, auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request, status int, v usersAdmin) {
	s.adminPage(w, r, "users", status, func(p *page) error {
		users, err := s.Store.DB().Users()
		if err != nil {
			return err
		}
		tokens, err := s.Tokens.List()
		if err != nil {
			return err
		}
		count := map[string]int{}
		for _, t := range tokens {
			count[t.User]++
		}
		locks, err := s.Store.DB().Lockouts()
		if err != nil {
			return err
		}
		for _, u := range users {
			row := userRow{User: u, Tokens: count[u.Username], Self: u.Username == p.User.Username, CreatedOn: day(u.Created)}
			if t, ok := locks[u.Username]; ok {
				row.Locked = t.UTC().Format("15:04") + " UTC"
			}
			v.Rows = append(v.Rows, row)
		}
		if v.Factor, err = s.factorRules(); err != nil {
			return err
		}
		if v.Sight, err = s.adminSightOptions(); err != nil {
			return err
		}
		v.Roles = config.Roles
		if v.Form == nil {
			v.Form = url.Values{"role": {"pentester"}}
		}
		p.Admin.Users = v
		return nil
	})
}

// newTempPassword makes a random temporary password: three groups of four
// letters and digits (no look-alikes).
func newTempPassword() string {
	const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 12)
	rand.Read(b)
	var sb strings.Builder
	for i, c := range b {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(chars[int(c)%len(chars)])
	}
	return sb.String()
}

// userAdd adds an account with a temporary password (typed or generated),
// shown once, or an MCP account, which has none: the form for its token comes
// next. In the simple workflow every account is a director: a posted role is
// ignored.
func (s *Server) userAdd(w http.ResponseWriter, r *http.Request) {
	actor := auth.UserFrom(r.Context())
	r.ParseForm()
	v := usersAdmin{Form: r.PostForm}
	name := strings.TrimSpace(r.FormValue("username"))
	email := strings.TrimSpace(r.FormValue("email"))
	admin, mcp := r.FormValue("admin") == "1", r.FormValue("mcp") == "1"
	pw := r.FormValue("password")
	refused := mcp && (admin || pw != "")
	if pw == "" {
		pw = newTempPassword()
	}
	role := r.FormValue("role")
	if s.flow().Simple {
		role = "director"
	}
	switch {
	case !store.ValidID(name):
		v.AddErr = "Username: letters, digits, dot, dash, underscore"
	case config.LongName(name):
		v.AddErr = longUsername
	case !config.ValidRole(role):
		v.AddErr = "Role: " + strings.Join(config.Roles, ", ")
	case emailProblem(email) != "":
		v.AddErr = emailProblem(email)
	case refused:
		v.AddErr = notForMCP
	case newPasswordProblem(pw) != "":
		v.AddErr = newPasswordProblem(pw)
	}
	if v.AddErr == "" {
		if _, ok, _ := s.Store.DB().User(name); ok {
			v.AddErr = "User " + name + " exists"
		}
	}
	if v.AddErr != "" {
		s.usersPage(w, r, http.StatusBadRequest, v)
		return
	}
	u := config.User{Username: name, Email: email, Role: role, IsAdmin: admin, MCP: mcp}
	if !mcp {
		hash, err := auth.HashPassword(pw)
		if err != nil {
			s.fail(w, err)
			return
		}
		// the password is the admin's, given to the user: they set their own
		// on first login
		u.PasswordHash, u.MustChange = hash, true
	}
	err := s.Store.AddAccount(u, actor)
	if errors.Is(err, db.ErrUserExists) || errors.Is(err, db.ErrEmailTaken) {
		v.AddErr = err.Error()
		s.usersPage(w, r, http.StatusBadRequest, v)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if mcp {
		http.Redirect(w, r, "/admin/users/"+name+"/tokens/new", http.StatusSeeOther)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.usersPage(w, r, http.StatusOK, usersAdmin{Once: tempPassword(name, pw)})
}

// target loads the account named in the path (404 when unknown).
func (s *Server) target(w http.ResponseWriter, r *http.Request) (config.User, bool) {
	u, ok, err := s.Store.DB().User(r.PathValue("name"))
	if err != nil {
		s.fail(w, err)
		return u, false
	}
	if !ok {
		http.NotFound(w, r)
	}
	return u, ok
}

// userRole sets an account's role; the simple workflow has none to set. An
// admin who makes themselves a director, who sees every engagement, is told to
// the other directors.
func (s *Server) userRole(w http.ResponseWriter, r *http.Request) {
	if s.flow().Simple {
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{Error: "The simple workflow has no roles"})
		return
	}
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	role := r.FormValue("role")
	if !config.ValidRole(role) {
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{Error: "Role: " + strings.Join(config.Roles, ", ")})
		return
	}
	actor := auth.UserFrom(r.Context())
	if err := s.Store.SetAccountRole(u.Username, role, actor); err != nil {
		s.fail(w, err)
		return
	}
	if u.Username == actor.Username && role == "director" && u.Role != role && s.Notifier != nil {
		s.Notifier.OwnDirector(actor.Username)
	}
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

// userAdmin turns the admin flag on (on=1) or off. Admins can't take their
// own.
func (s *Server) userAdmin(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	actor, on := auth.UserFrom(r.Context()), r.FormValue("on") == "1"
	if !on && u.Username == actor.Username {
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{Error: "Your own admin flag stays"})
		return
	}
	s.flagSaved(w, r, s.Store.SetAccountAdmin(u.Username, on, actor), u.Username+" is the last admin: the admin flag stays")
}

// userDisabled disables an account (on=1) or enables it. Admins can't disable
// themselves.
func (s *Server) userDisabled(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	actor, on := auth.UserFrom(r.Context()), r.FormValue("on") == "1"
	if on && u.Username == actor.Username {
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{Error: "You can't disable yourself"})
		return
	}
	s.flagSaved(w, r, s.Store.SetAccountDisabled(u.Username, on, actor), u.Username+" is the last admin: the account stays enabled")
}

// flagSaved answers the change of an account's flag. lastAdmin is said when the
// other admin lost the flag, or was disabled, in the same moment (by a second
// admin, or the command line): an enabled admin remains.
func (s *Server) flagSaved(w http.ResponseWriter, r *http.Request, err error, lastAdmin string) {
	if errors.Is(err, db.ErrLastAdmin) {
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{Error: lastAdmin})
		return
	}
	if errors.Is(err, db.ErrMCPAccount) {
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{Error: notForMCP})
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

// userReset gives the account a new temporary password, shown once; its
// sessions end and the user sets a new password on the next login.
func (s *Server) userReset(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	pw := newTempPassword()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.fail(w, err)
		return
	}
	err = s.Store.ResetAccountPassword(u.Username, hash, auth.UserFrom(r.Context()))
	if errors.Is(err, db.ErrMCPAccount) {
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{Error: notForMCP})
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.usersPage(w, r, http.StatusOK, usersAdmin{Once: tempPassword(u.Username, pw)})
}
