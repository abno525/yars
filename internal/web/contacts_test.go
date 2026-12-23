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
	contactsPath = "/e/acme/contacts"
	overviewPath = "/e/acme/overview"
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

// setContacts saves acme's contacts over the ones there.
func (e *env) setContacts(t *testing.T, rows ...db.Contact) {
	t.Helper()
	if err := e.srv.Store.UpdateContacts("acme", rows, store.ContactsHash(e.contacts(t)), wDora); err != nil {
		t.Fatal(err)
	}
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

// getContacts is the answer to a GET of path, which no cache keeps.
func (e *env) getContacts(t *testing.T, user, path string) string {
	t.Helper()
	rec := e.do(t, user, "GET", path, nil, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: %d, Cache-Control %q\n%s", path, rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	return rec.Body.String()
}

// postContacts posts f and returns the answer, which must have code and be kept
// by no cache.
func (e *env) postContacts(t *testing.T, user string, f url.Values, code int) string {
	t.Helper()
	rec := e.do(t, user, "POST", contactsPath, f, map[string]string{"HX-Request": "true"})
	if rec.Code != code {
		t.Fatalf("by %s: %d, want %d\n%s", user, rec.Code, code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `id="contacts"`) && rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", rec.Header().Get("Cache-Control"))
	}
	return rec.Body.String()
}

func TestContactsPanelAndEditor(t *testing.T) {
	e := setup(t)
	main := between(e.getContacts(t, "alice", overviewPath), "<main>", "</main>")
	bars, at := strings.Index(main, `class="bars"`), strings.Index(main, `id="contacts"`)
	if bars < 0 || at < bars || strings.Contains(main[at:], "<section") {
		t.Fatalf("the panel is not the last on the tab:\n%s", main)
	}
	const head = `<th class="c-cname">Name</th><th class="c-crole">Role</th><th class="c-cmail">Email</th><th class="c-cphone">Phone</th><th>Hours</th>`
	wantAll(t, "the empty panel", main[at:], "<h2>Contacts</h2>", `<span class="badge0">0</span>`, head+"</tr>", `<tr class="emptyrow"><td colspan="5">—</td></tr>`,
		`aria-keyshortcuts="E" data-kskip hx-get="`+contactsPath+`/edit"`)

	ed := e.getContacts(t, "alice", contactsPath+"/edit")
	noInline(t, "the editor", ed)
	wantAll(t, "an empty list's editor", ed, `class="panel editing" id="contacts"`, head+`<th class="c-x">`, `name="n" value="1"`, `name="name_0" value=""`, `name="hours_0" value=""`)
	if strings.Contains(ed, "data-dirty") || strings.Contains(ed, "data-unsaved") {
		t.Errorf("an empty row counts as a change:\n%s", ed)
	}

	zoe := db.Contact{Name: "Zoe <b>", Role: "CISO", Email: "zoe@client.example", Phone: "+1 555 0100", Hours: "9 to 17"}
	b := e.postContacts(t, "alice", contactsForm1(valueOf(ed, "base"), zoe, db.Contact{}, db.Contact{Name: " Adam "}), http.StatusOK)
	noInline(t, "the panel", b)
	wantAll(t, "the saved panel", b, `class="panel" id="contacts"`, `<span class="badge">2</span>`,
		`<td class="clip" title="Zoe &lt;b&gt;">Zoe &lt;b&gt;</td><td class="clip" title="CISO">CISO</td><td class="clip" title="zoe@client.example">zoe@client.example</td><td class="clip mono" title="&#43;1 555 0100">&#43;1 555 0100</td><td class="clip" title="9 to 17">9 to 17</td>`,
		`<td class="clip" title="Adam">Adam</td><td class="clip" title="">—</td><td class="clip" title="">—</td><td class="clip mono" title="">—</td><td class="clip" title="">—</td>`)
	if strings.Contains(b, "href=") {
		t.Errorf("a contact is a link:\n%s", b)
	}
	if got := e.contacts(t); !slices.Equal(got, []db.Contact{zoe, {Name: "Adam"}}) {
		t.Errorf("stored %+v", got)
	}
	for _, p := range []string{overviewPath, contactsPath} {
		wantAll(t, p, e.getContacts(t, "bob", p), "zoe@client.example")
	}
	wantAll(t, "the filled editor", e.getContacts(t, "bob", contactsPath+"/edit"), `name="n" value="2"`, `name="email_0" value="zoe@client.example"`, `name="name_1" value="Adam"`)
	wantAll(t, "style.css", stylesheet(t), ".atable.aedit.contacts td input { font: 500 14px var(--sans); }", ".atable.aedit.contacts td:nth-child(4) input { font: 500 13px var(--mono); }")
}

// A refused save (400, 409) brings the typed rows back, unsaved. A refused row
// keeps the base it was typed over; after a conflict the second Save writes the
// rows.
func TestContactsRefused(t *testing.T) {
	e := setup(t)
	first := store.ContactsHash(nil)
	theirs, mine := db.Contact{Name: "Theirs"}, db.Contact{Name: "Mine", Phone: "typed"}
	e.setContacts(t, theirs)
	b := e.postContacts(t, "alice", contactsForm1(first, theirs, db.Contact{Email: "alone@client.example"}), http.StatusBadRequest)
	wantAll(t, "a refused row", b, `>row 2: a name is required</span>`, "data-guard data-nodraft data-unsaved>", `value="alone@client.example" aria-label="Email" autocomplete="off" data-dirty>`)
	if valueOf(b, "base") != first {
		t.Error("a refused row took the base of now: its next save would write over the newer list")
	}
	for _, base := range []string{first, "none", ""} {
		b = e.postContacts(t, "alice", contactsForm1(base, mine), http.StatusConflict)
		wantAll(t, "a conflict", b, ">The list changed since you read it</span>", "data-guard data-nodraft data-unsaved>", `name="name_0" value="Mine"`, `name="phone_0" value="typed"`)
	}
	if got := e.contacts(t); !slices.Equal(got, []db.Contact{theirs}) {
		t.Errorf("a refused save stored %+v", got)
	}
	e.postContacts(t, "alice", contactsForm1(valueOf(b, "base"), mine), http.StatusOK)
	if got := e.contacts(t); !slices.Equal(got, []db.Contact{mine}) {
		t.Errorf("the second save stored %+v", got)
	}
}

// Add row and Remove are drawn from the posted rows, over the posted base, and
// nothing is saved.
func TestContactsAddRemove(t *testing.T) {
	e := setup(t)
	a, z := db.Contact{Name: "Adam", Hours: "always"}, db.Contact{Name: "Zoe"}
	e.setContacts(t, a, z)
	op := func(op string, rows ...db.Contact) string {
		t.Helper()
		f := contactsForm1("older", rows...)
		f.Set("op", op)
		return e.postContacts(t, "alice", f, http.StatusOK)
	}
	b := op("add", a, z)
	wantAll(t, "Add row", b, `name="base" value="older"`, `name="n" value="3"`, `name="hours_0" value="always"`, `name="name_2" value=""`)
	if strings.Contains(b, "data-dirty") || strings.Contains(b, "data-unsaved") {
		t.Errorf("an empty row counts as a change:\n%s", b)
	}
	if b = op("del-0", a, z); strings.Contains(b, "Adam") {
		t.Errorf("the removed row is there:\n%s", b)
	}
	wantAll(t, "Remove", b, "data-unsaved>", `name="n" value="1"`, `name="name_0" value="Zoe"`)
	wantAll(t, "every row removed", op("del-0", z), "data-unsaved>", `name="n" value="1"`, `name="name_0" value=""`)
	if b = op("add", make([]db.Contact, store.MaxContacts)...); !strings.Contains(b, `name="n" value="50"`) {
		t.Error("Add row goes past the limit")
	}
	if got := e.contacts(t); !slices.Equal(got, []db.Contact{a, z}) {
		t.Errorf("drawing stored %+v", got)
	}
}

func TestContactsArchived(t *testing.T) {
	e := setup(t)
	e.setContacts(t, db.Contact{Name: "Zoe"})
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.getContacts(t, "alice", overviewPath)
	if strings.Contains(b, contactsPath+"/edit") {
		t.Error("an archived engagement offers Edit")
	}
	wantAll(t, "archived", between(b, `id="contacts"`, "</section>"), "Zoe", `<span class="slot w96 lockslot">`)
	if rec := e.do(t, "alice", "GET", contactsPath+"/edit", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("edit: %d", rec.Code)
	}
	for _, op := range []string{"", "add"} {
		f := contactsForm1(store.ContactsHash(e.contacts(t)), db.Contact{Name: "Adam"})
		f.Set("op", op)
		e.postContacts(t, "alice", f, http.StatusForbidden)
	}
}

func TestContactsTeamOnlyPages(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"}) // on no team
	form := contactsForm1(store.ContactsHash(nil), db.Contact{Name: "Zoe"})
	for user, eng := range map[string]string{"pen2": "acme", "dora": "nope"} {
		for _, c := range [][2]string{{"GET", ""}, {"GET", "/edit"}, {"POST", ""}} {
			if rec := e.do(t, user, c[0], "/e/"+eng+"/contacts"+c[1], form, nil); rec.Code != http.StatusNotFound {
				t.Errorf("%s, %s /e/%s/contacts%s: %d", user, c[0], eng, c[1], rec.Code)
			}
		}
	}
	if got := e.contacts(t); got != nil {
		t.Errorf("stored %+v", got)
	}
}

// The browser keeps nothing that is typed: no draft, none offered, and no list
// of what was typed before.
func TestContactsKeepNoDraft(t *testing.T) {
	e := setup(t)
	ed := e.getContacts(t, "alice", contactsPath+"/edit")
	if tag := guardedForm(t, ed, contactsPath); !strings.Contains(tag, " data-guard data-nodraft") || strings.Contains(tag, "data-draft-via") {
		t.Errorf("the form: %s", tag)
	}
	if strings.Contains(ed, "data-draft") || strings.Contains(ed, "Restore") {
		t.Errorf("the editor offers a draft:\n%s", ed)
	}
	fields := regexp.MustCompile(`<input type="text"[^>]*>`).FindAllString(ed, -1)
	if len(fields) != 5 {
		t.Fatalf("%d fields", len(fields))
	}
	for _, f := range fields {
		if !strings.Contains(f, ` autocomplete="off"`) {
			t.Errorf("the browser remembers %s", f)
		}
	}
	// the footer has the place of Restore, and says when the session ended
	wantAll(t, "the footer", between(ed, `<div class="pfoot flush">`, "</form>"), `<span class="pstate error" data-pstate title=""></span>`, `<span class="slot w96"></span>`, `data-guard-cancel>Cancel</button>`)
}

func TestSimpleContacts(t *testing.T) {
	e := setupSimple(t)
	zoe := db.Contact{Name: "Zoe"}
	e.postContacts(t, "ben", contactsForm1(store.ContactsHash(nil), zoe), http.StatusOK)
	if got := e.contacts(t); !slices.Equal(got, []db.Contact{zoe}) {
		t.Errorf("stored %+v", got)
	}
}
