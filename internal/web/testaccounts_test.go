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

const testAccountsPath = "/e/acme/accounts"

// testAccounts are acme's test accounts as stored.
func (e *env) testAccounts(t *testing.T) []db.TestAccount {
	t.Helper()
	as, err := e.srv.Store.DB().TestAccounts("acme")
	if err != nil {
		t.Fatal(err)
	}
	return as
}

// setTestAccounts saves acme's test accounts over the ones there.
func (e *env) setTestAccounts(t *testing.T, rows ...db.TestAccount) {
	t.Helper()
	if err := e.srv.Store.UpdateTestAccounts("acme", rows, store.TestAccountList.Hash(e.testAccounts(t)), wDora); err != nil {
		t.Fatal(err)
	}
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

// postTestAccounts posts f and returns the answer, which must have code and be
// kept by no cache.
func (e *env) postTestAccounts(t *testing.T, user string, f url.Values, code int) string {
	t.Helper()
	rec := e.do(t, user, "POST", testAccountsPath, f, map[string]string{"HX-Request": "true"})
	if rec.Code != code {
		t.Fatalf("by %s: %d, want %d\n%s", user, rec.Code, code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `id="test-accounts"`) && rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", rec.Header().Get("Cache-Control"))
	}
	return rec.Body.String()
}

func TestAccountsPanelAndEditor(t *testing.T) {
	e := setup(t)
	main := between(e.getContacts(t, "alice", overviewPath), "<main>", "</main>")
	contacts, at := strings.Index(main, `id="contacts"`), strings.Index(main, `id="test-accounts"`)
	if contacts < 0 || at < contacts || strings.Contains(main[at:], "<section") {
		t.Fatalf("the panel is not the last on the tab, under Contacts:\n%s", main)
	}
	const head = `<th class="c-tacc">Account</th><th class="c-trole">Role</th><th>Password in</th>`
	wantAll(t, "the empty panel", main[at:], "<h2>Test accounts</h2>", `<span class="badge0">0</span>`, head+"</tr>", `<tr class="emptyrow"><td colspan="3">—</td></tr>`,
		`aria-keyshortcuts="E" data-kskip hx-get="`+testAccountsPath+`/edit"`)

	ed := e.getContacts(t, "alice", testAccountsPath+"/edit")
	noInline(t, "the editor", ed)
	wantAll(t, "an empty list's editor", ed, `class="panel editing" id="test-accounts"`, head+`<th class="c-x">`, `name="n" value="1"`, `name="account_0" value=""`, `name="kept_0" value=""`)
	if strings.Contains(ed, "data-dirty") || strings.Contains(ed, "data-unsaved") {
		t.Errorf("an empty row counts as a change:\n%s", ed)
	}

	admin := db.TestAccount{Account: "test-admin <b>", Role: "administrator", Kept: "ACME / admin"}
	b := e.postTestAccounts(t, "alice", testAccountsForm1(valueOf(ed, "base"), admin, db.TestAccount{}, db.TestAccount{Account: " test-user "}), http.StatusOK)
	noInline(t, "the panel", b)
	wantAll(t, "the saved panel", b, `class="panel" id="test-accounts"`, `<span class="badge">2</span>`,
		`<td class="clip mono" title="test-admin &lt;b&gt;">test-admin &lt;b&gt;</td><td class="clip" title="administrator">administrator</td><td class="clip" title="ACME / admin">ACME / admin</td>`,
		`<td class="clip mono" title="test-user">test-user</td><td class="clip" title="">—</td><td class="clip" title="">—</td>`)
	if strings.Contains(b, "href=") {
		t.Errorf("a test account is a link:\n%s", b)
	}
	if got := e.testAccounts(t); !slices.Equal(got, []db.TestAccount{admin, {Account: "test-user"}}) {
		t.Errorf("stored %+v", got)
	}
	if got := e.contacts(t); got != nil {
		t.Errorf("the contacts are %+v", got)
	}
	for _, p := range []string{overviewPath, testAccountsPath} {
		wantAll(t, p, e.getContacts(t, "bob", p), "ACME / admin")
	}
	wantAll(t, "the filled editor", e.getContacts(t, "bob", testAccountsPath+"/edit"), `name="n" value="2"`, `name="kept_0" value="ACME / admin"`, `name="account_1" value="test-user"`)
	css := styleSheet(t)
	css.want(t, ".atable.aedit.testaccounts td:nth-child(2) input", "font: 500 14px var(--sans)")
	css.want(t, ".atable.aedit.testaccounts td:nth-child(3) input", "font: 500 14px var(--sans)")
}

// YARS asks where a password is kept and has no field for one.
func TestAccountsHaveNoPasswordField(t *testing.T) {
	ed := setup(t).getContacts(t, "alice", testAccountsPath+"/edit")
	var names []string
	for _, m := range regexp.MustCompile(`<input type="([a-z]+)" name="([a-z]+)`).FindAllStringSubmatch(ed, -1) {
		names = append(names, m[1]+" "+m[2])
	}
	if want := []string{"hidden base", "hidden n", "text account", "text role", "text kept"}; !slices.Equal(names, want) || strings.Count(ed, "<input") != len(want) || strings.Contains(ed, "<textarea") {
		t.Errorf("the fields are %q, want %q:\n%s", names, want, ed)
	}
	wantAll(t, "the field's label", ed, `<th>Password in</th>`, `aria-label="Password in"`)
}

// A refused save (400, 409) brings the typed rows back, unsaved. A refused row
// keeps the base it was typed over; after a conflict the second Save writes the
// rows.
func TestAccountsRefused(t *testing.T) {
	e := setup(t)
	first := store.TestAccountList.Hash(nil)
	theirs, mine := db.TestAccount{Account: "theirs"}, db.TestAccount{Account: "mine", Kept: "typed"}
	e.setTestAccounts(t, theirs)
	b := e.postTestAccounts(t, "alice", testAccountsForm1(first, theirs, db.TestAccount{Kept: "alone"}), http.StatusBadRequest)
	wantAll(t, "a refused row", b, `>row 2: an account is required</span>`, "data-guard data-nodraft data-unsaved>", `value="alone" aria-label="Password in" autocomplete="off" data-dirty>`)
	if valueOf(b, "base") != first {
		t.Error("a refused row took the base of now: its next save would write over the newer list")
	}
	for _, base := range []string{first, "none", ""} {
		b = e.postTestAccounts(t, "alice", testAccountsForm1(base, mine), http.StatusConflict)
		wantAll(t, "a conflict", b, ">The list changed since you read it</span>", "data-guard data-nodraft data-unsaved>", `name="account_0" value="mine"`, `name="kept_0" value="typed"`)
	}
	if got := e.testAccounts(t); !slices.Equal(got, []db.TestAccount{theirs}) {
		t.Errorf("a refused save stored %+v", got)
	}
	e.postTestAccounts(t, "alice", testAccountsForm1(valueOf(b, "base"), mine), http.StatusOK)
	if got := e.testAccounts(t); !slices.Equal(got, []db.TestAccount{mine}) {
		t.Errorf("the second save stored %+v", got)
	}
}

// Add row and Remove are drawn from the posted rows, over the posted base, and
// nothing is saved.
func TestAccountsAddRemove(t *testing.T) {
	e := setup(t)
	a, z := db.TestAccount{Account: "test-admin", Kept: "ACME / admin"}, db.TestAccount{Account: "test-user"}
	e.setTestAccounts(t, a, z)
	op := func(op string, rows ...db.TestAccount) string {
		t.Helper()
		f := testAccountsForm1("older", rows...)
		f.Set("op", op)
		return e.postTestAccounts(t, "alice", f, http.StatusOK)
	}
	b := op("add", a, z)
	wantAll(t, "Add row", b, `name="base" value="older"`, `name="n" value="3"`, `name="kept_0" value="ACME / admin"`, `name="account_2" value=""`)
	if strings.Contains(b, "data-dirty") || strings.Contains(b, "data-unsaved") {
		t.Errorf("an empty row counts as a change:\n%s", b)
	}
	if b = op("del-0", a, z); strings.Contains(b, "test-admin") {
		t.Errorf("the removed row is there:\n%s", b)
	}
	wantAll(t, "Remove", b, "data-unsaved>", `name="n" value="1"`, `name="account_0" value="test-user"`)
	wantAll(t, "every row removed", op("del-0", z), "data-unsaved>", `name="n" value="1"`, `name="account_0" value=""`)
	if b = op("add", make([]db.TestAccount, store.TestAccountList.Max)...); !strings.Contains(b, `name="n" value="100"`) {
		t.Error("Add row goes past the limit")
	}
	if got := e.testAccounts(t); !slices.Equal(got, []db.TestAccount{a, z}) {
		t.Errorf("drawing stored %+v", got)
	}
}

func TestAccountsArchived(t *testing.T) {
	e := setup(t)
	e.setTestAccounts(t, db.TestAccount{Account: "test-user"})
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.getContacts(t, "alice", overviewPath)
	if strings.Contains(b, testAccountsPath+"/edit") {
		t.Error("an archived engagement offers Edit")
	}
	wantAll(t, "archived", between(b, `id="test-accounts"`, "</section>"), "test-user", `<span class="slot w96 lockslot">`)
	if rec := e.do(t, "alice", "GET", testAccountsPath+"/edit", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("edit: %d", rec.Code)
	}
	for _, op := range []string{"", "add"} {
		f := testAccountsForm1(store.TestAccountList.Hash(e.testAccounts(t)), db.TestAccount{Account: "test-admin"})
		f.Set("op", op)
		e.postTestAccounts(t, "alice", f, http.StatusForbidden)
	}
}

func TestAccountsTeamOnlyPages(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"}) // on no team
	form := testAccountsForm1(store.TestAccountList.Hash(nil), db.TestAccount{Account: "test-user"})
	for user, eng := range map[string]string{"pen2": "acme", "dora": "nope"} {
		for _, c := range [][2]string{{"GET", ""}, {"GET", "/edit"}, {"POST", ""}} {
			if rec := e.do(t, user, c[0], "/e/"+eng+"/accounts"+c[1], form, nil); rec.Code != http.StatusNotFound {
				t.Errorf("%s, %s /e/%s/accounts%s: %d", user, c[0], eng, c[1], rec.Code)
			}
		}
	}
	if got := e.testAccounts(t); got != nil {
		t.Errorf("stored %+v", got)
	}
}

// The browser keeps nothing that is typed: no draft, none offered, and no list
// of what was typed before.
func TestAccountsKeepNoDraft(t *testing.T) {
	e := setup(t)
	ed := e.getContacts(t, "alice", testAccountsPath+"/edit")
	if tag := guardedForm(t, ed, testAccountsPath); !strings.Contains(tag, " data-guard data-nodraft") || strings.Contains(tag, "data-draft-via") {
		t.Errorf("the form: %s", tag)
	}
	if strings.Contains(ed, "data-draft") || strings.Contains(ed, "Restore") {
		t.Errorf("the editor offers a draft:\n%s", ed)
	}
	fields := regexp.MustCompile(`<input type="text"[^>]*>`).FindAllString(ed, -1)
	if len(fields) != 3 {
		t.Fatalf("%d fields", len(fields))
	}
	for _, f := range fields {
		if !strings.Contains(f, ` autocomplete="off"`) {
			t.Errorf("the browser remembers %s", f)
		}
	}
	wantAll(t, "the footer", between(ed, `<div class="pfoot flush">`, "</form>"), `<span class="pstate error" data-pstate title=""></span>`, `<span class="slot w96"></span>`, `data-guard-cancel>Cancel</button>`)
}

func TestSimpleAccounts(t *testing.T) {
	e := setupSimple(t)
	user := db.TestAccount{Account: "test-user"}
	e.postTestAccounts(t, "ben", testAccountsForm1(store.TestAccountList.Hash(nil), user), http.StatusOK)
	if got := e.testAccounts(t); !slices.Equal(got, []db.TestAccount{user}) {
		t.Errorf("stored %+v", got)
	}
}
