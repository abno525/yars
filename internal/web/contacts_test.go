package web

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

func TestContactsPanelAndEditor(t *testing.T) {
	e := setup(t)
	main := between(e.getContacts(t, "alice", overviewPath), "<main>", "</main>")
	bars, at := strings.Index(main, `class="bars"`), strings.Index(main, `id="contacts"`)
	if bars < 0 || at < bars {
		t.Fatalf("the panel is not below the bars:\n%s", main)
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
	b := e.postList(t, "alice", contactsPath, contactsForm1(valueOf(ed, "base"), zoe, db.Contact{}, db.Contact{Name: " Adam "}), http.StatusOK)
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
	css := styleSheet(t)
	css.want(t, ".atable.aedit.contacts td input", "font: 500 14px var(--sans)")
	css.want(t, ".atable.aedit.contacts td:nth-child(4) input", "font: 500 13px var(--mono)")
}
