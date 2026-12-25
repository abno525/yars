package web

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/webhook"
)

// tables is every row of the database as text, by table.
func (e *env) tables(t *testing.T) map[string]string {
	t.Helper()
	d := e.srv.Store.DB()
	names, err := d.Query("SELECT name FROM sqlite_master WHERE type = 'table'")
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for names.Next() {
		var n string
		if err := names.Scan(&n); err != nil {
			t.Fatal(err)
		}
		all = append(all, n)
	}
	names.Close()
	out := map[string]string{}
	for _, n := range all {
		rows, err := d.Query(`SELECT * FROM "` + n + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		vals := make([]any, len(cols))
		for i := range vals {
			vals[i] = new(any)
		}
		var b strings.Builder
		for rows.Next() {
			if err := rows.Scan(vals...); err != nil {
				t.Fatal(err)
			}
			for _, v := range vals {
				if v = *v.(*any); v != nil {
					if raw, ok := v.([]byte); ok {
						v = string(raw)
					}
					fmt.Fprintln(&b, v)
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		out[n] = b.String()
	}
	return out
}

// The client's contacts are personal data, and the test accounts open the
// client's systems: each list is in its own table and on the Overview tab, and
// nowhere else. Not in a report or an export, a file or a commit, a search, an
// event, a notice, Activity or the service log.
func TestContactsStayInTheDatabase(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.scriptDest(t, "dump.yaml", "Dump")
	if _, _, err := e.srv.Webhooks.Create("https://hooks.example/x", webhook.Events, webhook.Scope{All: true, Full: true}, "dora"); err != nil {
		t.Fatal(err)
	}
	const mark, accMark = "Marker8c4v", "Marker5k2w"
	zoe := db.Contact{Name: "Zoe " + mark, Role: "CISO " + mark, Email: mark + "@client.example", Phone: "+1 " + mark, Hours: "9 to 17 " + mark}
	e.postContacts(t, "alice", contactsForm1(store.ContactList.Hash(nil), zoe, zoe), http.StatusOK)
	e.postContacts(t, "alice", contactsForm1(store.ContactList.Hash([]db.Contact{zoe, zoe}), zoe), http.StatusOK)
	admin := db.TestAccount{Account: "test-admin " + accMark, Role: "administrator " + accMark, Kept: "Vault entry " + accMark}
	e.postTestAccounts(t, "alice", testAccountsForm1(store.TestAccountList.Hash(nil), admin, admin), http.StatusOK)
	e.postTestAccounts(t, "alice", testAccountsForm1(store.TestAccountList.Hash([]db.TestAccount{admin, admin}), admin), http.StatusOK)
	// each list: its mark, its table, words of its rows beside the mark and its
	// lines in Activity
	lists := []struct {
		what, mark, table string
		words, acts       []string
	}{
		{"a contact", mark, "engagement_contacts", []string{"Zoe", "@client.example"}, []string{"eng.contacts", "contacts 0 → 2", "contacts 2 → 1"}},
		{"a test account", accMark, "engagement_accounts", []string{"test-admin", "Vault entry"}, []string{"eng.accounts", "test accounts 0 → 2", "test accounts 2 → 1"}},
	}
	clean := func(what, text string) {
		t.Helper()
		if text == "" {
			t.Errorf("%s: nothing to look at", what)
		}
		for _, l := range lists {
			if i := strings.Index(strings.ToLower(text), strings.ToLower(l.mark)); i >= 0 {
				t.Errorf("%s has %s: …%s…", what, l.what, text[max(0, i-80):min(len(text), i+80)])
			}
		}
	}

	for name, x := range e.withdrawnDocs(t) {
		clean(name, x)
	}
	// a script's file is made at once: the answer's address has it, not the job's
	to, err := url.Parse(e.pressWith(t, "dora", "dest", "dump").Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	input := e.do(t, "dora", "GET", "/e/acme/export/download/"+to.Query().Get("dl"), nil, nil).Body.String()
	wantAll(t, "a script's input", input, `"engagement":`, `"testers":`)
	clean("a script's input", input)
	for _, id := range []string{"zip", "full"} {
		b := e.pressWith(t, "dora", "download", id).Body.Bytes()
		zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range zr.File {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			r.Close()
			if err != nil {
				t.Fatal(err)
			}
			clean(id+" "+f.Name, f.Name+"\n"+string(got))
		}
	}

	// archived too: the state file is written then
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	full := httptest.NewRecorder()
	e.h.ServeHTTP(full, e.fullZip(context.Background()))
	clean("the state of an archived engagement", string(inZip(t, full.Body.Bytes(), "acme/"+store.StateFileName)))
	for _, dir := range []string{e.dir, filepath.Join(e.dir, "engagements", "acme")} {
		log, err := exec.Command("git", "-C", dir, "log", "-p", "--all").Output()
		if err != nil {
			t.Fatal(err)
		}
		clean("the history of "+dir, string(log))
	}
	err = filepath.WalkDir(e.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || strings.HasPrefix(d.Name(), "yars.db") {
			return err
		}
		b, err := os.ReadFile(p)
		clean(p, p+"\n"+string(b))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	acts := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String()
	clean("Activity", acts)
	e.srv.Notifier.Wait()
	tables := e.tables(t)
	if tables["webhook_deliveries"] == "" || tables["notifications"] == "" || tables["audit"] == "" {
		t.Fatalf("the tables this test is about are empty: %d", len(tables))
	}
	for _, l := range lists {
		res := e.do(t, "dora", "GET", "/search?q="+l.mark, nil, nil).Body.String()
		// the page repeats what was searched for, so the text around it is looked for
		if !strings.Contains(res, `class="emptyrow"`) || strings.Contains(res, l.words[0]) || strings.Contains(res, l.words[1]) {
			t.Errorf("a search for %s finds something:\n%s", l.what, between(res, "<main>", "</main>"))
		}
		wantAll(t, "Activity", acts, l.acts...)
		if !strings.Contains(tables[l.table], l.mark) {
			t.Errorf("%s is not in %s", l.what, l.table)
		}
		delete(tables, l.table)
	}
	for name, text := range tables {
		if text != "" {
			clean("the table "+name, text)
		}
	}
	clean("the log", e.log.Text())
}
