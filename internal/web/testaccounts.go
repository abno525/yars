package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// testAccountsView is the Test accounts panel on the Overview tab, and its
// editor. As with the contacts no cache of a browser keeps an answer that has
// them, and the editor keeps no draft. It has no field for a password.
type testAccountsView struct {
	Rows        []db.TestAccount
	Base, Error string
	ReadOnly    bool
	Dirty       bool   // the editor's fields are unsaved
	URL         string // the panel and the save; its editor is URL/edit
}

func (s *Server) routesTestAccounts(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/accounts", s.testAccountsGet)
	mux.HandleFunc("GET /e/{eng}/accounts/edit", s.testAccountsEdit)
	mux.HandleFunc("POST /e/{eng}/accounts", s.testAccountsPost)
}

// testAccountsOf is the panel of the request's engagement, for its user.
func (s *Server) testAccountsOf(w http.ResponseWriter, r *http.Request) (testAccountsView, error) {
	w.Header().Set("Cache-Control", "no-store")
	eng := r.PathValue("eng")
	rows, err := s.Store.TestAccounts(eng, auth.UserFrom(r.Context()))
	if err != nil {
		return testAccountsView{}, err
	}
	return testAccountsView{Rows: rows, Base: store.TestAccountsHash(rows), ReadOnly: s.Store.Archived(eng), URL: "/e/" + eng + "/accounts"}, nil
}

// testAccountsEditable is testAccountsOf for a change: not of an archived
// engagement.
func (s *Server) testAccountsEditable(w http.ResponseWriter, r *http.Request) (testAccountsView, bool) {
	v, err := s.testAccountsOf(w, r)
	if err == nil && v.ReadOnly {
		err = store.ErrArchived
	}
	if err != nil {
		s.fail(w, err)
		return v, false
	}
	return v, true
}

func (s *Server) testAccountsGet(w http.ResponseWriter, r *http.Request) {
	v, err := s.testAccountsOf(w, r)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "eng_overview.html", "testaccounts_panel", v)
}

func (s *Server) testAccountsEdit(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.testAccountsEditable(w, r); ok {
		s.exec(w, "eng_overview.html", "testaccounts_editor", v.editor(v.Rows, ""))
	}
}

// editor is the editor of v, the list as it is saved now, holding rows, with msg
// on its message line. An empty list opens with one empty row, which is no
// change.
func (v testAccountsView) editor(rows []db.TestAccount, msg string) testAccountsView {
	clean, err := store.CleanTestAccounts(rows)
	v.Dirty = msg != "" || err != nil || !slices.Equal(clean, v.Rows)
	v.Rows, v.Error = rows, msg
	if len(rows) == 0 {
		v.Rows = []db.TestAccount{{}}
	}
	return v
}

// testAccountsForm is the editor's rows: account_i, role_i and kept_i for i < n.
func testAccountsForm(form url.Values) []db.TestAccount {
	out := make([]db.TestAccount, rowCount(form))
	for i := range out {
		k := "_" + strconv.Itoa(i)
		out[i] = db.TestAccount{Account: form.Get("account" + k), Role: form.Get("role" + k), Kept: form.Get("kept" + k)}
	}
	return out
}

// testAccountsPost edits the rows on the server (rowOp) or saves them, as
// contactsPost does.
func (s *Server) testAccountsPost(w http.ResponseWriter, r *http.Request) {
	v, ok := s.testAccountsEditable(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	rows, base := testAccountsForm(r.PostForm), r.PostForm.Get("base")
	if out, ok := rowOp(rows, r.PostForm.Get("op"), store.MaxTestAccounts); ok {
		v = v.editor(out, "")
		v.Base = base // still editing against what was shown
		s.exec(w, "eng_overview.html", "testaccounts_editor", v)
		return
	}
	err := s.Store.UpdateTestAccounts(r.PathValue("eng"), rows, base, auth.UserFrom(r.Context()))
	switch {
	case errors.Is(err, store.ErrConflict):
		if v, ok = s.testAccountsEditable(w, r); ok {
			s.execStatus(w, http.StatusConflict, "eng_overview.html", "testaccounts_editor", v.editor(rows, "The list changed since you read it"))
		}
	case errors.Is(err, store.ErrInvalidValue):
		v = v.editor(rows, refusedValue(err))
		v.Base = base
		s.execStatus(w, http.StatusBadRequest, "eng_overview.html", "testaccounts_editor", v)
	case err != nil:
		s.fail(w, err)
	default:
		s.testAccountsGet(w, r)
	}
}
