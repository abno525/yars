package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// teamPanel is a panel on the Overview tab with a list the team keeps
// (store.TeamList), and its editor. The lists are personal data and accounts:
// no cache of a browser keeps an answer that has them, and the editor keeps no
// draft.
type teamPanel[T comparable] struct {
	list             store.TeamList[T]
	id, title, class string // of the panel, and of its table
	path             string // under /e/{eng}/
	cols             []listCol
	rows             func(*store.Store, string, config.User) ([]T, error)
	save             func(*store.Store, string, []T, string, config.User) error
}

// listCol is a column: its cells are posted as Key_0, Key_1, ….
type listCol struct {
	Key, Head, Class string
	Mono             bool
}

var (
	contactPanel = teamPanel[db.Contact]{list: store.ContactList, id: "contacts", title: "Contacts", class: "contacts", path: "contacts",
		cols: []listCol{{Key: "name", Head: "Name", Class: "c-cname"}, {Key: "role", Head: "Role", Class: "c-crole"}, {Key: "email", Head: "Email", Class: "c-cmail"},
			{Key: "phone", Head: "Phone", Class: "c-cphone", Mono: true}, {Key: "hours", Head: "Hours"}},
		rows: (*store.Store).Contacts, save: (*store.Store).UpdateContacts}
	// there is no field for a password: Password in is where it is kept
	testAccountPanel = teamPanel[db.TestAccount]{list: store.TestAccountList, id: "test-accounts", title: "Test accounts", class: "testaccounts", path: "accounts",
		cols: []listCol{{Key: "account", Head: "Account", Class: "c-tacc", Mono: true}, {Key: "role", Head: "Role", Class: "c-trole"}, {Key: "kept", Head: "Password in"}},
		rows: (*store.Store).TestAccounts, save: (*store.Store).UpdateTestAccounts}
)

func (s *Server) routesTeamLists(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/contacts", contactPanel.get(s))
	mux.HandleFunc("GET /e/{eng}/contacts/edit", contactPanel.edit(s))
	mux.HandleFunc("POST /e/{eng}/contacts", contactPanel.post(s))
	mux.HandleFunc("GET /e/{eng}/accounts", testAccountPanel.get(s))
	mux.HandleFunc("GET /e/{eng}/accounts/edit", testAccountPanel.edit(s))
	mux.HandleFunc("POST /e/{eng}/accounts", testAccountPanel.post(s))
}

// teamListView is a teamPanel as the templates draw it.
type teamListView struct {
	ID, Title, Class string
	Cols             []listCol
	Rows             [][]string
	Base, Error      string
	ReadOnly         bool
	Dirty            bool   // the editor's fields are unsaved
	URL              string // the panel and the save; its editor is URL/edit
}

func (p teamPanel[T]) texts(rows []T) [][]string {
	var out [][]string
	for _, row := range rows {
		out = append(out, p.list.Fields(row))
	}
	return out
}

// view is the panel of the request's engagement, for its user, and its rows.
func (p teamPanel[T]) view(s *Server, w http.ResponseWriter, r *http.Request) (teamListView, []T, error) {
	w.Header().Set("Cache-Control", "no-store")
	eng := r.PathValue("eng")
	rows, err := p.rows(s.Store, eng, auth.UserFrom(r.Context()))
	if err != nil {
		return teamListView{}, nil, err
	}
	return teamListView{ID: p.id, Title: p.title, Class: p.class, Cols: p.cols, Rows: p.texts(rows), Base: p.list.Hash(rows),
		ReadOnly: s.Store.Archived(eng), URL: "/e/" + eng + "/" + p.path}, rows, nil
}

// editable is view for a change: not of an archived engagement.
func (p teamPanel[T]) editable(s *Server, w http.ResponseWriter, r *http.Request) (teamListView, []T, bool) {
	v, rows, err := p.view(s, w, r)
	if err == nil && v.ReadOnly {
		err = store.ErrArchived
	}
	if err != nil {
		s.fail(w, err)
		return v, nil, false
	}
	return v, rows, true
}

// editor is the editor of v, whose list is saved now, holding rows, with msg on
// its message line. An empty list opens with one empty row, which is no change.
func (p teamPanel[T]) editor(v teamListView, saved, rows []T, msg string) teamListView {
	clean, err := p.list.Clean(rows)
	v.Dirty = msg != "" || err != nil || !slices.Equal(clean, saved)
	if len(rows) == 0 {
		rows = make([]T, 1)
	}
	v.Rows, v.Error = p.texts(rows), msg
	return v
}

// form is the editor's rows as they were posted.
func (p teamPanel[T]) form(form url.Values) []T {
	out := make([]T, rowCount(form))
	for i := range out {
		f := make([]string, len(p.cols))
		for k, c := range p.cols {
			f[k] = form.Get(c.Key + "_" + strconv.Itoa(i))
		}
		out[i] = p.list.Row(f)
	}
	return out
}

func (p teamPanel[T]) get(s *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, _, err := p.view(s, w, r)
		if err != nil {
			s.fail(w, err)
			return
		}
		s.exec(w, "eng_overview.html", "teamlist_panel", v)
	}
}

func (p teamPanel[T]) edit(s *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if v, saved, ok := p.editable(s, w, r); ok {
			s.exec(w, "eng_overview.html", "teamlist_editor", p.editor(v, saved, saved, ""))
		}
	}
}

// post edits the rows on the server (rowOp) or saves them, as targetsPost does.
func (p teamPanel[T]) post(s *Server) http.HandlerFunc {
	draw := func(w http.ResponseWriter, status int, v teamListView) {
		s.execStatus(w, status, "eng_overview.html", "teamlist_editor", v)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		v, saved, ok := p.editable(s, w, r)
		if !ok {
			return
		}
		r.ParseForm()
		rows, base := p.form(r.PostForm), r.PostForm.Get("base")
		if out, ok := rowOp(rows, r.PostForm.Get("op"), p.list.Max); ok {
			v = p.editor(v, saved, out, "")
			v.Base = base // still editing against what was shown
			draw(w, http.StatusOK, v)
			return
		}
		err := p.save(s.Store, r.PathValue("eng"), rows, base, auth.UserFrom(r.Context()))
		switch {
		case errors.Is(err, store.ErrConflict):
			if v, saved, ok = p.editable(s, w, r); ok {
				draw(w, http.StatusConflict, p.editor(v, saved, rows, "The list changed since you read it"))
			}
		case errors.Is(err, store.ErrInvalidValue):
			v = p.editor(v, saved, rows, store.Refusal(err))
			v.Base = base
			draw(w, http.StatusBadRequest, v)
		case err != nil:
			s.fail(w, err)
		default:
			p.get(s)(w, r)
		}
	}
}
