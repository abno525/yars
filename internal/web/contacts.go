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

// contactsView is the Contacts panel on the Overview tab, and its editor. They
// are personal data: no cache of a browser keeps an answer that has them, and
// the editor keeps no draft.
type contactsView struct {
	Rows        []db.Contact
	Base, Error string
	ReadOnly    bool
	Dirty       bool   // the editor's fields are unsaved
	URL         string // the panel and the save; its editor is URL/edit
}

func (s *Server) routesContacts(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/contacts", s.contactsGet)
	mux.HandleFunc("GET /e/{eng}/contacts/edit", s.contactsEdit)
	mux.HandleFunc("POST /e/{eng}/contacts", s.contactsPost)
}

// contactsOf is the panel of the request's engagement, for its user.
func (s *Server) contactsOf(w http.ResponseWriter, r *http.Request) (contactsView, error) {
	w.Header().Set("Cache-Control", "no-store")
	eng := r.PathValue("eng")
	rows, err := s.Store.Contacts(eng, auth.UserFrom(r.Context()))
	if err != nil {
		return contactsView{}, err
	}
	return contactsView{Rows: rows, Base: store.ContactsHash(rows), ReadOnly: s.Store.Archived(eng), URL: "/e/" + eng + "/contacts"}, nil
}

// contactsEditable is contactsOf for a change: not of an archived engagement.
func (s *Server) contactsEditable(w http.ResponseWriter, r *http.Request) (contactsView, bool) {
	v, err := s.contactsOf(w, r)
	if err == nil && v.ReadOnly {
		err = store.ErrArchived
	}
	if err != nil {
		s.fail(w, err)
		return v, false
	}
	return v, true
}

func (s *Server) contactsGet(w http.ResponseWriter, r *http.Request) {
	v, err := s.contactsOf(w, r)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "eng_overview.html", "contacts_panel", v)
}

func (s *Server) contactsEdit(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.contactsEditable(w, r); ok {
		s.exec(w, "eng_overview.html", "contacts_editor", v.editor(v.Rows, ""))
	}
}

// editor is the editor of v, the list as it is saved now, holding rows, with msg
// on its message line. An empty list opens with one empty row, which is no
// change.
func (v contactsView) editor(rows []db.Contact, msg string) contactsView {
	clean, err := store.CleanContacts(rows)
	v.Dirty = msg != "" || err != nil || !slices.Equal(clean, v.Rows)
	v.Rows, v.Error = rows, msg
	if len(rows) == 0 {
		v.Rows = []db.Contact{{}}
	}
	return v
}

// contactsForm is the editor's rows: name_i, role_i, email_i, phone_i and
// hours_i for i < n.
func contactsForm(form url.Values) []db.Contact {
	out := make([]db.Contact, rowCount(form))
	for i := range out {
		k := "_" + strconv.Itoa(i)
		out[i] = db.Contact{Name: form.Get("name" + k), Role: form.Get("role" + k), Email: form.Get("email" + k), Phone: form.Get("phone" + k), Hours: form.Get("hours" + k)}
	}
	return out
}

// contactsPost edits the rows on the server (rowOp) or saves them, as
// targetsPost does.
func (s *Server) contactsPost(w http.ResponseWriter, r *http.Request) {
	v, ok := s.contactsEditable(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	rows, base := contactsForm(r.PostForm), r.PostForm.Get("base")
	if out, ok := rowOp(rows, r.PostForm.Get("op"), store.MaxContacts); ok {
		v = v.editor(out, "")
		v.Base = base // still editing against what was shown
		s.exec(w, "eng_overview.html", "contacts_editor", v)
		return
	}
	err := s.Store.UpdateContacts(r.PathValue("eng"), rows, base, auth.UserFrom(r.Context()))
	switch {
	case errors.Is(err, store.ErrConflict):
		if v, ok = s.contactsEditable(w, r); ok {
			s.execStatus(w, http.StatusConflict, "eng_overview.html", "contacts_editor", v.editor(rows, "The list changed since you read it"))
		}
	case errors.Is(err, store.ErrInvalidValue):
		v = v.editor(rows, refusedValue(err))
		v.Base = base
		s.execStatus(w, http.StatusBadRequest, "eng_overview.html", "contacts_editor", v)
	case err != nil:
		s.fail(w, err)
	default:
		s.contactsGet(w, r)
	}
}
