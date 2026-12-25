package web

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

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
	b := e.postList(t, "alice", testAccountsPath, testAccountsForm1(valueOf(ed, "base"), admin, db.TestAccount{}, db.TestAccount{Account: " test-user "}), http.StatusOK)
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
