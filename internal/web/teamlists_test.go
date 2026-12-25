package web

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

const (
	contactsPath     = "/e/acme/contacts"
	testAccountsPath = "/e/acme/accounts"
	overviewPath     = "/e/acme/overview"
)

// contacts are acme's contacts as stored.
func (e *env) contacts(t *testing.T) []db.Contact {
	t.Helper()
	cs, err := e.srv.Store.DB().Contacts("acme")
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// testAccounts are acme's test accounts as stored.
func (e *env) testAccounts(t *testing.T) []db.TestAccount {
	t.Helper()
	as, err := e.srv.Store.DB().TestAccounts("acme")
	if err != nil {
		t.Fatal(err)
	}
	return as
}

// contactsForm1 is the editor's form over base.
func contactsForm1(base string, rows ...db.Contact) url.Values {
	f := url.Values{"base": {base}, "n": {strconv.Itoa(len(rows))}}
	for i, c := range rows {
		k := "_" + strconv.Itoa(i)
		for name, v := range map[string]string{"name": c.Name, "role": c.Role, "email": c.Email, "phone": c.Phone, "hours": c.Hours} {
			f.Set(name+k, v)
		}
	}
	return f
}

// testAccountsForm1 is the editor's form over base.
func testAccountsForm1(base string, rows ...db.TestAccount) url.Values {
	f := url.Values{"base": {base}, "n": {strconv.Itoa(len(rows))}}
	for i, a := range rows {
		k := "_" + strconv.Itoa(i)
		for name, v := range map[string]string{"account": a.Account, "role": a.Role, "kept": a.Kept} {
			f.Set(name+k, v)
		}
	}
	return f
}

// getContacts is the answer to a GET of path, which no cache keeps.
func (e *env) getContacts(t *testing.T, user, path string) string {
	t.Helper()
	rec := e.do(t, user, "GET", path, nil, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: %d, Cache-Control %q\n%s", path, rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	return rec.Body.String()
}

// postList posts f to a list's path and returns the answer, which must have
// code. A panel in it is kept by no cache.
func (e *env) postList(t *testing.T, user, path string, f url.Values, code int) string {
	t.Helper()
	rec := e.do(t, user, "POST", path, f, map[string]string{"HX-Request": "true"})
	if rec.Code != code {
		t.Fatalf("by %s: %d, want %d\n%s", user, rec.Code, code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `class="panel`) != (code != http.StatusForbidden) {
		t.Errorf("%d with the wrong answer:\n%s", code, rec.Body.String())
	}
	if code != http.StatusForbidden && rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", rec.Header().Get("Cache-Control"))
	}
	return rec.Body.String()
}

// pageList is one of the lists of the Overview tab.
type pageList[T comparable] struct {
	list        store.TeamList[T]
	path, id    string
	first, last string // the names of its first and its last field
	lastLabel   string
	need        string
	form        func(base string, rows ...T) url.Values
	stored      func(*env, *testing.T) []T
	save        func(*store.Store, string, []T, string, config.User) error
	a, z, alone T // a has the first and the last field, z the first, alone the last
}

// set saves acme's list over the one there.
func (l pageList[T]) set(t *testing.T, e *env, rows ...T) {
	t.Helper()
	if err := l.save(e.srv.Store, "acme", rows, l.list.Hash(l.stored(e, t)), wDora); err != nil {
		t.Fatal(err)
	}
}

// field is how the editor holds v in a field.
func field(name string, row int, v string) string {
	return `name="` + name + `_` + strconv.Itoa(row) + `" value="` + v + `"`
}

func TestContactsList(t *testing.T) {
	testPageList(t, pageList[db.Contact]{
		list: store.ContactList, path: contactsPath, id: "contacts", first: "name", last: "hours", lastLabel: "Hours", need: "a name is required",
		form: contactsForm1, stored: (*env).contacts, save: (*store.Store).UpdateContacts,
		a: db.Contact{Name: "row-a", Hours: "last of a"}, z: db.Contact{Name: "row-z"}, alone: db.Contact{Hours: "alone"},
	})
}

func TestAccountsList(t *testing.T) {
	testPageList(t, pageList[db.TestAccount]{
		list: store.TestAccountList, path: testAccountsPath, id: "test-accounts", first: "account", last: "kept", lastLabel: "Password in", need: "an account is required",
		form: testAccountsForm1, stored: (*env).testAccounts, save: (*store.Store).UpdateTestAccounts,
		a: db.TestAccount{Account: "row-a", Kept: "last of a"}, z: db.TestAccount{Account: "row-z"}, alone: db.TestAccount{Kept: "alone"},
	})
}

func testPageList[T comparable](t *testing.T, l pageList[T]) {
	for name, test := range map[string]func(*testing.T, pageList[T]){
		"refused": pageListRefused[T], "add and remove": pageListAddRemove[T], "archived": pageListArchived[T],
		"team only": pageListTeamOnly[T], "no draft": pageListNoDraft[T], "simple": pageListSimple[T],
	} {
		t.Run(name, func(t *testing.T) { test(t, l) })
	}
}

// A refused save (400, 409) brings the typed rows back, unsaved. A refused row
// keeps the base it was typed over; after a conflict the second Save writes the
// rows.
func pageListRefused[T comparable](t *testing.T, l pageList[T]) {
	e := setup(t)
	first := l.list.Hash(nil)
	l.set(t, e, l.z)
	b := e.postList(t, "alice", l.path, l.form(first, l.z, l.alone), http.StatusBadRequest)
	wantAll(t, "a refused row", b, `>row 2: `+l.need+`</span>`, "data-guard data-nodraft data-unsaved>", `value="alone" aria-label="`+l.lastLabel+`" autocomplete="off" data-dirty>`)
	if valueOf(b, "base") != first {
		t.Error("a refused row took the base of now: its next save would write over the newer list")
	}
	for _, base := range []string{first, "none", ""} {
		b = e.postList(t, "alice", l.path, l.form(base, l.a), http.StatusConflict)
		wantAll(t, "a conflict", b, ">The list changed since you read it</span>", "data-guard data-nodraft data-unsaved>", field(l.first, 0, "row-a"), field(l.last, 0, "last of a"))
	}
	if got := l.stored(e, t); !slices.Equal(got, []T{l.z}) {
		t.Errorf("a refused save stored %+v", got)
	}
	e.postList(t, "alice", l.path, l.form(valueOf(b, "base"), l.a), http.StatusOK)
	if got := l.stored(e, t); !slices.Equal(got, []T{l.a}) {
		t.Errorf("the second save stored %+v", got)
	}
}

// Add row and Remove are drawn from the posted rows, over the posted base, and
// nothing is saved.
func pageListAddRemove[T comparable](t *testing.T, l pageList[T]) {
	e := setup(t)
	l.set(t, e, l.a, l.z)
	op := func(op string, rows ...T) string {
		t.Helper()
		f := l.form("older", rows...)
		f.Set("op", op)
		return e.postList(t, "alice", l.path, f, http.StatusOK)
	}
	b := op("add", l.a, l.z)
	wantAll(t, "Add row", b, `name="base" value="older"`, `name="n" value="3"`, field(l.last, 0, "last of a"), field(l.first, 2, ""))
	if strings.Contains(b, "data-dirty") || strings.Contains(b, "data-unsaved") {
		t.Errorf("an empty row counts as a change:\n%s", b)
	}
	if b = op("del-0", l.a, l.z); strings.Contains(b, "row-a") {
		t.Errorf("the removed row is there:\n%s", b)
	}
	wantAll(t, "Remove", b, "data-unsaved>", `name="n" value="1"`, field(l.first, 0, "row-z"))
	wantAll(t, "every row removed", op("del-0", l.z), "data-unsaved>", `name="n" value="1"`, field(l.first, 0, ""))
	if b = op("add", make([]T, l.list.Max)...); !strings.Contains(b, `name="n" value="`+strconv.Itoa(l.list.Max)+`"`) {
		t.Error("Add row goes past the limit")
	}
	if got := l.stored(e, t); !slices.Equal(got, []T{l.a, l.z}) {
		t.Errorf("drawing stored %+v", got)
	}
}

func pageListArchived[T comparable](t *testing.T, l pageList[T]) {
	e := setup(t)
	l.set(t, e, l.z)
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.getContacts(t, "alice", overviewPath)
	if strings.Contains(b, l.path+"/edit") {
		t.Error("an archived engagement offers Edit")
	}
	wantAll(t, "archived", between(b, `id="`+l.id+`"`, "</section>"), "row-z", `<span class="slot w96 lockslot">`)
	if rec := e.do(t, "alice", "GET", l.path+"/edit", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("edit: %d", rec.Code)
	}
	for _, op := range []string{"", "add"} {
		f := l.form(l.list.Hash(l.stored(e, t)), l.a)
		f.Set("op", op)
		e.postList(t, "alice", l.path, f, http.StatusForbidden)
	}
}

func pageListTeamOnly[T comparable](t *testing.T, l pageList[T]) {
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"}) // on no team
	form := l.form(l.list.Hash(nil), l.z)
	for user, path := range map[string]string{"pen2": l.path, "dora": strings.Replace(l.path, "/acme/", "/nope/", 1)} {
		for _, c := range [][2]string{{"GET", ""}, {"GET", "/edit"}, {"POST", ""}} {
			if rec := e.do(t, user, c[0], path+c[1], form, nil); rec.Code != http.StatusNotFound {
				t.Errorf("%s, %s %s%s: %d", user, c[0], path, c[1], rec.Code)
			}
		}
	}
	if got := l.stored(e, t); got != nil {
		t.Errorf("stored %+v", got)
	}
}

// The browser keeps nothing that is typed: no draft, none offered, and no list
// of what was typed before.
func pageListNoDraft[T comparable](t *testing.T, l pageList[T]) {
	e := setup(t)
	ed := e.getContacts(t, "alice", l.path+"/edit")
	if tag := guardedForm(t, ed, l.path); !strings.Contains(tag, " data-guard data-nodraft") || strings.Contains(tag, "data-draft-via") {
		t.Errorf("the form: %s", tag)
	}
	if strings.Contains(ed, "data-draft") || strings.Contains(ed, "Restore") {
		t.Errorf("the editor offers a draft:\n%s", ed)
	}
	fields := regexp.MustCompile(`<input type="text"[^>]*>`).FindAllString(ed, -1)
	if want := len(l.list.Fields(l.z)); len(fields) != want {
		t.Fatalf("%d fields, want %d", len(fields), want)
	}
	for _, f := range fields {
		if !strings.Contains(f, ` autocomplete="off"`) {
			t.Errorf("the browser remembers %s", f)
		}
	}
	// the footer has the place of Restore, and says when the session ended
	wantAll(t, "the footer", between(ed, `<div class="pfoot flush">`, "</form>"), `<span class="pstate" data-pstate title=""></span>`, `<span class="slot w96"></span>`, `data-guard-cancel>Cancel</button>`)
}

func pageListSimple[T comparable](t *testing.T, l pageList[T]) {
	e := setupSimple(t)
	e.postList(t, "ben", l.path, l.form(l.list.Hash(nil), l.z), http.StatusOK)
	if got := l.stored(e, t); !slices.Equal(got, []T{l.z}) {
		t.Errorf("stored %+v", got)
	}
}
