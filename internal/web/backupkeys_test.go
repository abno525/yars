package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/seal"
)

// keysForm is the Backup encryption panel's form with these fields.
func keysForm(keys ...string) url.Values {
	f := url.Values{"key1": {""}, "key2": {""}, "key3": {""}}
	for i, k := range keys {
		f.Set(fmt.Sprintf("key%d", i+1), k)
	}
	return f
}

// keysPanel is the Backup encryption panel of a page.
func keysPanel(t *testing.T, page string) string {
	t.Helper()
	p := between(page, `<form class="panel sys" id="backupenc" method="post" action="/admin/system/backup/keys">`, "</form>")
	if p == "" {
		t.Fatal("the page has no Backup encryption panel")
	}
	return p
}

var keyField = regexp.MustCompile(`<label class="frow"><span class="flabel">(Recipient \d)</span><input class="monoin" name="(key\d)" value="([^"]*)" maxlength="4096" autocomplete="off" spellcheck="false"( autofocus)?></label>`)

// keyFields are the values of the panel's three fields, and which one takes
// the focus (0: none).
func keyFields(t *testing.T, panel string) (values []string, focus int) {
	t.Helper()
	for i, m := range keyField.FindAllStringSubmatch(panel, -1) {
		if m[1] != fmt.Sprintf("Recipient %d", i+1) || m[2] != fmt.Sprintf("key%d", i+1) {
			t.Fatalf("field %d is %s, %s", i+1, m[1], m[2])
		}
		values = append(values, m[3])
		if m[4] != "" {
			focus = i + 1
		}
	}
	if len(values) != 3 || strings.Count(panel, "<input") != 3 {
		t.Fatalf("%d fields:\n%.3000s", len(values), panel)
	}
	return values, focus
}

// cell is the value of a stat of a panel.
func cell(panel, label string) string {
	return strings.TrimPrefix(between(panel, `<span class="sl">`+label+`</span>`, "</div>"), `<span class="sl">`+label+`</span>`)
}

// The panel stands between Backup and Retention, with three rows whatever is
// stored; a row that does not read is shown as it is, so that it can be
// corrected.
func TestBackupKeysPanel(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	var at []int
	for _, id := range []string{`id="backup"`, `id="backupenc"`, `id="retention"`} {
		at = append(at, strings.Index(b, id))
	}
	if at[0] < 0 || !slices.IsSorted(at) {
		t.Errorf("Backup, Backup encryption and Retention at %v", at)
	}
	p := keysPanel(t, b)
	wantAll(t, "the panel", p, `<h2>Backup encryption</h2>`, `<span class="pstate error" title=""></span><button class="btn save sm w96">Save</button>`)
	if strings.Contains(p, "data-guard") {
		t.Error("what is typed is kept as a draft: it may be a secret key")
	}
	if cell(p, "Recipients") != `<span class="sv">0</span>` || cell(p, "Changed") != `<span class="sv">—</span>` || cell(p, "By") != `<span class="sv">—</span>` {
		t.Errorf("stats without keys:\n%.1500s", p)
	}
	_, k := sealKeys(t, 3)
	for _, c := range []struct {
		row   string
		want  []string
		count string
	}{
		{"", []string{"", "", ""}, "0"},
		{k[0], []string{k[0], "", ""}, "1"},
		{strings.Join(k, "\n"), k, "3"},
		{"nonsense\n" + k[1], []string{"nonsense", k[1], ""}, "2"},
		{"a\nb\nc\nd", []string{"a", "b", "c"}, "4"},
	} {
		if err := e.srv.Store.DB().SetSetting(db.BackupKeysKey, c.row); err != nil {
			t.Fatal(err)
		}
		p := keysPanel(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String())
		if got, focus := keyFields(t, p); !slices.Equal(got, c.want) || focus != 0 {
			t.Errorf("%.20q: %.20q, focus %d", c.row, got, focus)
		}
		if got := cell(p, "Recipients"); got != `<span class="sv">`+c.count+`</span>` {
			t.Errorf("%.20q: Recipients %s", c.row, got)
		}
	}
}

func TestBackupKeysSave(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "dirk", Role: "director", IsAdmin: true})
	_, k := sealKeys(t, 2)
	save := func(user string, form url.Values, want []string, by, count string) {
		t.Helper()
		if rec := e.do(t, user, "POST", "/admin/system/backup/keys", form, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/system#backupenc" {
			t.Fatalf("save %d %s", rec.Code, rec.Header().Get("Location"))
		}
		p := keysPanel(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String())
		if got, _ := keyFields(t, p); !slices.Equal(got, want) {
			t.Errorf("fields %.20q", got)
		}
		if cell(p, "Recipients") != `<span class="sv">`+count+`</span>` || cell(p, "By") != `<span class="sv">`+by+`</span>` || !strings.Contains(cell(p, "Changed"), "<time ") {
			t.Errorf("stats:\n%.1500s", p)
		}
	}
	save("dora", keysForm("", " "+k[0]+" "), []string{k[0], "", ""}, "dora", "1")
	// the later save counts
	save("dirk", keysForm(k[1], k[0]), []string{k[1], k[0], ""}, "dirk", "2")

	// the Backup panel says how the last backup was made
	sealed := func(want string) {
		t.Helper()
		e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil)
		b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
		if got := cell(between(b, `id="backup"`, "</form>"), "Encrypted"); got != `<span class="sv">`+want+`</span>` {
			t.Errorf("Encrypted %s, want %s", got, want)
		}
	}
	sealed("Yes")
	save("dora", keysForm(), []string{"", "", ""}, "dora", "0")
	sealed("No")
	l, _, err := e.srv.Store.DB().AuditQuery(db.AuditFilter{Action: "setting.backup_keys", Limit: 10})
	if err != nil || len(l) != 3 || l[0].Detail != "none" || l[1].Actor != "dirk" {
		t.Errorf("audit %+v %v", l, err)
	}
}

// A key that cannot be saved is refused on the page, at its field. The fields
// show what is stored and never what was sent: that may be a secret key.
func TestBackupKeysRefused(t *testing.T) {
	e := setup(t)
	ids, k := sealKeys(t, 3)
	if rec := e.do(t, "dora", "POST", "/admin/system/backup/keys", keysForm(k[0]), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d", rec.Code)
	}
	secret := ids[1].Secret()
	for _, c := range []struct {
		form url.Values
		slot int
		want string
	}{
		{keysForm(k[1], "marker-of-the-input"), 2, "Recipient 2: not an age public key"},
		{keysForm("", "", secret), 3, "Recipient 3: a secret key"},
		{keysForm(strings.ToLower(secret)), 1, "Recipient 1: a secret key"},
		{keysForm(k[1], k[1]), 2, "Recipient 2: the same as recipient 1"},
		{keysForm("age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z"), 1, "Recipient 1: an age key of the older kind, not post-quantum"},
		{keysForm(strings.Repeat("x", 100<<10)), 1, "Recipient 1: not an age public key"},
	} {
		rec := e.do(t, "dora", "POST", "/admin/system/backup/keys", c.form, nil)
		b := rec.Body.String()
		p := keysPanel(t, b)
		if rec.Code != http.StatusBadRequest || !strings.Contains(p, `<span class="pstate error" title="`+c.want+`">`+c.want+`</span>`) {
			t.Errorf("%s: %d\n%.1500s", c.want, rec.Code, p)
		}
		if got, focus := keyFields(t, p); focus != c.slot || !slices.Equal(got, []string{k[0], "", ""}) {
			t.Errorf("%s: fields %.20q, focus %d", c.want, got, focus)
		}
		if strings.Contains(b, "marker-of-the-input") || strings.Contains(strings.ToUpper(b), "SECRET-KEY-") {
			t.Errorf("%s: the page shows what was sent", c.want)
		}
	}
	if got, err := e.srv.Store.BackupKeys(); err != nil || !slices.Equal(got, k[:1]) {
		t.Errorf("stored: %.20q %v", got, err)
	}
	if strings.Contains(strings.ToUpper(e.log.Text()), "SECRET-KEY-") {
		t.Error("the log holds the secret key")
	}
	l, err := e.srv.Store.DB().AuditLog(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range l {
		if strings.Contains(strings.ToUpper(a.Target+a.Detail), "SECRET-KEY-") {
			t.Errorf("the audit log holds the secret key: %s", a.Action)
		}
	}
	// a corrected save repairs a stored row that does not read
	if err := e.srv.Store.DB().SetSetting(db.BackupKeysKey, "nonsense"); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "dora", "POST", "/admin/system/backup/keys", keysForm(k[2]), nil); rec.Code != http.StatusSeeOther {
		t.Errorf("repair %d", rec.Code)
	}
	if got, _ := e.srv.Store.BackupKeys(); !slices.Equal(got, k[2:]) {
		t.Errorf("repaired to %.20q", got)
	}
}

// Only the three fields, sent and empty, turn the encryption off. A request
// without them, or with a body that does not read, leaves the keys as they are.
func TestBackupKeysFieldsMissing(t *testing.T) {
	e := setup(t)
	_, k := sealKeys(t, 2)
	multi := map[string]string{"Content-Type": "multipart/form-data; boundary=b"}
	for name, c := range map[string]struct {
		query string
		form  url.Values
		hdr   map[string]string
	}{
		"no body":                     {},
		"no field":                    {form: url.Values{}},
		"another name":                {form: url.Values{"key": {k[1]}}},
		"two of three":                {form: url.Values{"key1": {k[1]}, "key2": {""}}},
		"in the address":              {query: "?key1=&key2=&key3=", form: url.Values{}},
		"multipart that is none":      {form: keysForm(), hdr: multi},
		"multipart, no boundary":      {form: keysForm(), hdr: map[string]string{"Content-Type": "multipart/form-data"}},
		"a type that is not a form's": {form: keysForm(), hdr: map[string]string{"Content-Type": "text/plain"}},
	} {
		if err := e.srv.Store.SetBackupKeys(k[:1], config.User{Username: "dora", IsAdmin: true}); err != nil {
			t.Fatal(err)
		}
		if rec := e.do(t, "dora", "POST", "/admin/system/backup/keys"+c.query, c.form, c.hdr); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
		if got, err := e.srv.Store.BackupKeys(); err != nil || !slices.Equal(got, k[:1]) {
			t.Errorf("%s: stored %.20q %v", name, got, err)
		}
	}
	if rec := e.do(t, "dora", "POST", "/admin/system/backup/keys", keysForm(), nil); rec.Code != http.StatusSeeOther {
		t.Errorf("three empty fields: %d", rec.Code)
	}
	if got, err := e.srv.Store.BackupKeys(); err != nil || len(got) != 0 {
		t.Errorf("three empty fields: stored %.20q %v", got, err)
	}
}

func TestBackupKeysAdminOnly(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "dirk", Role: "director"})
	_, k := sealKeys(t, 1)
	for _, u := range []string{"alice", "bob", "dirk"} {
		if rec := e.do(t, u, "POST", "/admin/system/backup/keys", keysForm(k[0]), nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s: %d", u, rec.Code)
		}
	}
	if rec := e.do(t, "", "POST", "/admin/system/backup/keys", keysForm(k[0]), nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Errorf("without a session: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.do(t, "dora", "POST", "/admin/system/backup/keys", keysForm(k[0]), map[string]string{"Sec-Fetch-Site": "cross-site"}); rec.Code != http.StatusForbidden {
		t.Errorf("from another site: %d", rec.Code)
	}
	if got, err := e.srv.Store.BackupKeys(); err != nil || len(got) != 0 {
		t.Errorf("stored: %.20q %v", got, err)
	}
}

// The simple workflow has the panel too, for its admins.
func TestBackupKeysSimple(t *testing.T) {
	e := setupSimple(t)
	_, k := sealKeys(t, 1)
	if rec := e.do(t, "anna", "POST", "/admin/system/backup/keys", keysForm(k[0]), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d", rec.Code)
	}
	if got, _ := keyFields(t, keysPanel(t, e.do(t, "anna", "GET", "/admin/system", nil, nil).Body.String())); got[0] != k[0] {
		t.Errorf("fields %.20q", got)
	}
	if rec := e.do(t, "anna", "POST", "/admin/system/backup", url.Values{}, nil); !seal.IsSealed(rec.Body.Bytes()) {
		t.Errorf("the download is not encrypted: %d", rec.Code)
	}
}

// Nothing moves when a save is refused: the panel differs in the text of the
// slot, its title and the focus alone.
func TestBackupKeysSameLayout(t *testing.T) {
	e := setup(t)
	before := keysPanel(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String())
	after := keysPanel(t, e.do(t, "dora", "POST", "/admin/system/backup/keys", keysForm("x"), nil).Body.String())
	const msg = "Recipient 1: not an age public key"
	if strings.Count(after, msg) != 2 || strings.Count(after, " autofocus") != 1 {
		t.Fatalf("the refused panel:\n%s", after)
	}
	if got := strings.Replace(strings.ReplaceAll(after, msg, ""), " autofocus", "", 1); got != before {
		t.Errorf("refused:\n%s\nbefore:\n%s", got, before)
	}
	noInline(t, "the panel", after)
}
