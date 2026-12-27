package web

import (
	"archive/zip"
	"bytes"
	"html"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/backup"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/secret"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
)

func zipNames(t *testing.T, body []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		out[f.Name] = b
	}
	return out
}

// Admin › System names the running version in its Server panel.
func TestSystemPageShowsVersion(t *testing.T) {
	e := setup(t)
	e.srv.Version = "v9"
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	if !strings.Contains(b, `<span class="sl">Version</span><span class="sv" title="v9">v9</span>`) {
		_, panel, _ := strings.Cut(b, "<h2>Server</h2>")
		t.Fatalf("the Server panel:\n%.1200s", panel)
	}
}

// The backup holds the main repo, every engagement repo and a snapshot of
// the database; the secret key only when asked for.
func TestBackupZip(t *testing.T) {
	e := setup(t)
	if err := secret.EnsureKey(e.dir); err != nil {
		t.Fatal(err)
	}
	// the live database file inside the data dir is never copied as is
	os.WriteFile(filepath.Join(e.dir, ".yars", "yars.db"), []byte("live"), 0o600)
	// a download, the key with it, is a POST: a link from another site can't start one
	if rec := e.do(t, "dora", "GET", "/admin/system/backup?key=1", nil, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET backup %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", "/admin/system/backup", url.Values{"key": {"1"}}, map[string]string{"Sec-Fetch-Site": "cross-site"}); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site backup %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", "/admin/system/backup", url.Values{}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin backup %d", rec.Code)
	}
	rec := e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" || !strings.Contains(rec.Header().Get("Content-Disposition"), "yars-backup-") {
		t.Fatalf("backup %d %v", rec.Code, rec.Header())
	}
	files := zipNames(t, rec.Body.Bytes())
	for _, want := range []string{".git/HEAD", "engagements/acme/.git/HEAD", "engagements/acme/engagement.yaml", ".yars/yars.db"} {
		if _, ok := files[want]; !ok {
			t.Errorf("backup lacks %s", want)
		}
	}
	// the database is a snapshot (VACUUM INTO), in place of the live file
	if !bytes.HasPrefix(files[".yars/yars.db"], []byte("SQLite format 3")) {
		t.Fatal("database snapshot is not a database")
	}
	for name := range files {
		if strings.HasSuffix(name, "secret.key") || strings.HasSuffix(name, "-wal") {
			t.Fatalf("backup has %s", name)
		}
	}
	files = zipNames(t, e.do(t, "dora", "POST", "/admin/system/backup", url.Values{"key": {"1"}}, nil).Body.Bytes())
	if _, ok := files[".yars/secret.key"]; !ok {
		t.Fatal("key not included when asked for")
	}
	l, _ := e.srv.Store.DB().AuditLog(1)
	if len(l) != 1 || l[0].Action != "backup" || !strings.HasPrefix(l[0].Detail, "with key · ") || !strings.HasSuffix(l[0].Detail, " KB · plain") {
		t.Fatalf("audit %+v", l)
	}
}

// The download copies each repository under the store's lock of it, so it
// waits for a commit in progress; what it sends is a whole backup.
func TestBackupDownloadUsesStoreLocks(t *testing.T) {
	e := setup(t)
	unlock := e.srv.Store.LockEngagement("acme")
	done := make(chan []byte)
	go func() {
		done <- e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil).Body.Bytes()
	}()
	select {
	case <-done:
		unlock()
		t.Fatal("the download did not wait for the engagement's lock")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	p := filepath.Join(t.TempDir(), "backup.zip")
	if err := os.WriteFile(p, <-done, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := backup.Verify(p)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Engagements != 1 || rep.Findings != 1 {
		t.Fatalf("report %+v", rep)
	}
}

// A backup that fails before any byte is sent (here: no temporary folder for
// the database snapshot) answers with an error, not a broken download.
func TestBackupEarlyFailureIsAnError(t *testing.T) {
	e := setupSerial(t)
	t.Setenv("TMPDIR", filepath.Join(e.dir, "missing"))
	rec := e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); strings.Contains(ct, "zip") || rec.Header().Get("Content-Disposition") != "" {
		t.Fatalf("an error sent as a download: %v", rec.Header())
	}
	if l, _ := e.srv.Store.DB().AuditLog(1); len(l) == 1 && l[0].Action == "backup" {
		t.Fatalf("a failed backup is audited: %+v", l)
	}
}

func TestAdminSystem(t *testing.T) {
	e := setup(t)
	e.srv.MigrateStatus = func() []string { return []string{".yars/users.yaml"} }
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	for _, want := range []string{"Users", "Engagements", "Findings", "Chat messages", "Data folder", "Index build", `name="key"`} {
		if !strings.Contains(b, want) {
			t.Fatalf("system page lacks %q", want)
		}
	}
	// every panel's actions sit in its header, next to the title
	heads := map[string][]string{
		"Health":     {"Checked", ">Run integrity<"},
		"Backup":     {">Download backup<"},
		"Operations": {">Sync pointers<", ">Rebuild index<", ">Migrate status<"},
	}
	for h, wants := range heads {
		head := between(b, "<h2>"+h, `<div class="pbody`)
		if head == "" {
			t.Fatalf("no %s panel", h)
		}
		for _, w := range wants {
			if !strings.Contains(head, w) {
				t.Fatalf("%s header lacks %q:\n%s", h, w, head)
			}
		}
	}
	// stat rows: equal cells
	if strings.Count(b, `<div class="st">`) < 10 {
		t.Fatalf("stat cells:\n%s", b)
	}
	// a backup shows as the last one, with who made it
	e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil)
	b = e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	if st := between(b, "<h2>Backup", "</form>"); !strings.Contains(st, `<span class="sv">dora</span>`) || strings.Contains(st, `<span class="sv">—</span>`) {
		t.Fatalf("last backup:\n%s", st)
	}
	// the backup's own size, not the database's (the Server panel has that);
	// the settings (.yars in the main repo) go in too
	st := between(b, "<h2>Backup", "</form>")
	if !strings.Contains(st, `<span class="sl">Size</span><span class="sv">`) || strings.Contains(st, `<span class="sl">Database</span>`) ||
		!strings.Contains(st, `<span class="sv">without key</span>`) || !strings.Contains(st, "checked disabled>Settings</label>") {
		t.Fatalf("backup stats:\n%s", st)
	}
	if sv := between(b, "<h2>Server", "</section>"); !strings.Contains(sv, `<span class="sl">Git clone</span>`) {
		t.Fatalf("server panel:\n%s", sv)
	}
	// an operation answers with a redirect (a reload doesn't run it again);
	// the page after it shows the result once
	op := func(path, want string) {
		t.Helper()
		rec := e.do(t, "dora", "POST", path, url.Values{}, nil)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/system" {
			t.Fatalf("%s %d %q", path, rec.Code, rec.Header().Get("Location"))
		}
		if b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(); !strings.Contains(b, want) {
			t.Fatalf("%s result lacks %q:\n%s", path, want, b)
		}
		if b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(); strings.Contains(b, want) {
			t.Fatalf("%s result shown twice", path)
		}
	}
	op("/admin/system/reindex", "Rebuilt")
	op("/admin/system/sync", "Synced")
	op("/admin/system/migrate", ".yars/users.yaml")
	e.do(t, "dora", "POST", "/admin/system/migrate", url.Values{}, nil)
	if b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(); !strings.Contains(b, "v"+strconv.Itoa(db.SchemaVersion)) {
		t.Fatal("migrate status lacks the schema")
	}
}

// The Backup panel names everything a backup holds. The box of evidence is
// the last one, so the one that can be ticked stands where it stood.
func TestBackupContentsEvidence(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	var got []string
	for _, l := range strings.Split(between(b, `<span class="sl">Contents</span>`, "</form>"), "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, `<label class="chk">`) {
			got = append(got, l)
		}
	}
	want := []string{
		`<label class="chk"><input type="checkbox" checked disabled>Database</label>`,
		`<label class="chk"><input type="checkbox" checked disabled>Repos</label>`,
		`<label class="chk"><input type="checkbox" checked disabled>Settings</label>`,
		`<label class="chk"><input type="checkbox" name="key" value="1">Keys</label>`,
		`<label class="chk"><input type="checkbox" checked disabled>Evidence</label>`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("the boxes of Contents:\n%s", strings.Join(got, "\n"))
	}
}

// The health checks run on Run integrity, not on every page load or after
// an operation; the page shows the last run. The AI provider is only
// pinged on Run integrity.
func TestSystemHealthCached(t *testing.T) {
	e := setupSerial(t) // t.Setenv
	// a provider with a key, at an address that refuses at once
	e.srv.Cfg.AI = config.AIConfig{Provider: "openai", BaseURL: "http://127.0.0.1:1/v1", Model: "m1", APIKeyEnv: "YARS_TEST_AI_KEY"}
	t.Setenv("YARS_TEST_AI_KEY", "k")
	e.rules(t, styleRules, nil)
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	if n := e.srv.healthRuns.Load(); n != 1 {
		t.Fatalf("%d runs on first load", n)
	}
	if !strings.Contains(between(b, ">AI provider<", "</tr>"), ">Not run<") {
		t.Fatalf("AI pinged on a page load:\n%s", b)
	}
	e.do(t, "dora", "GET", "/admin/system", nil, nil)
	e.do(t, "dora", "POST", "/admin/system/reindex", url.Values{}, nil)
	e.do(t, "dora", "GET", "/admin/system", nil, nil)
	if n := e.srv.healthRuns.Load(); n != 1 {
		t.Fatalf("%d runs after reloads and an operation", n)
	}
	if rec := e.do(t, "alice", "POST", "/admin/system/check", url.Values{}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin check %d", rec.Code)
	}
	rec := e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/system" || e.srv.healthRuns.Load() != 2 {
		t.Fatalf("run integrity %d runs %d", rec.Code, e.srv.healthRuns.Load())
	}
	b = e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	if strings.Contains(between(b, ">AI provider<", "</tr>"), ">Not run<") {
		t.Fatalf("AI not checked by Run integrity:\n%s", b)
	}
	if !strings.Contains(b, `action="/admin/system/check"`) {
		t.Fatal("no Run integrity form")
	}
}

func TestAdminAI(t *testing.T) {
	e := setupSerial(t) // t.Setenv
	const key = "sk-live-0123456789abcdef3f2a"
	form := url.Values{"provider": {"openai"}, "base_url": {"https://api.example.com/v1"}, "model": {"m1"}, "key": {key}}
	if rec := e.do(t, "dora", "POST", "/admin/ai", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d %s", rec.Code, rec.Body.String())
	}
	d := e.srv.Store.DB()
	if v, _ := d.Setting("ai.model"); v != "m1" {
		t.Fatalf("model %q", v)
	}
	if v, _ := d.Setting("ai.key"); v == "" || strings.Contains(v, key) || strings.Contains(v, "3f2a") {
		t.Fatalf("key stored as %q", v)
	}
	b := e.do(t, "dora", "GET", "/admin/ai", nil, nil).Body.String()
	if strings.Contains(b, key) || !strings.Contains(b, "…3f2a") {
		t.Fatalf("key shown:\n%s", b)
	}
	// saving with an empty key field keeps the stored key
	form.Set("key", "")
	form.Set("model", "m2")
	e.do(t, "dora", "POST", "/admin/ai", form, nil)
	if b := e.do(t, "dora", "GET", "/admin/ai", nil, nil).Body.String(); !strings.Contains(b, "…3f2a") || !strings.Contains(b, `value="m2"`) {
		t.Fatal("key lost on save")
	}
	// http is only for localhost, unknown providers are refused
	for _, f := range []url.Values{
		{"provider": {"openai"}, "base_url": {"http://example.com"}},
		{"provider": {"bard"}},
	} {
		if rec := e.do(t, "dora", "POST", "/admin/ai", f, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("%v: %d", f, rec.Code)
		}
	}
	// the environment variable wins
	e.srv.Cfg.AI.APIKeyEnv = "YARS_TEST_AI_KEY"
	t.Setenv("YARS_TEST_AI_KEY", "from-env-9z9z")
	b = e.do(t, "dora", "GET", "/admin/ai", nil, nil).Body.String()
	if !strings.Contains(b, "YARS_TEST_AI_KEY") || strings.Contains(b, "9z9z") {
		t.Fatalf("env key:\n%s", b)
	}
	// … only at config.yaml's provider and address: here the page set
	// another address, so the env key is not in use
	if !strings.Contains(b, `class="tag idle" title="YARS_TEST_AI_KEY"`) {
		t.Fatalf("env key shown in use for the page's address:\n%s", b)
	}
	e.srv.Cfg.AI.Provider, e.srv.Cfg.AI.BaseURL = "openai", "https://api.example.com/v1"
	b = e.do(t, "dora", "GET", "/admin/ai", nil, nil).Body.String()
	if !strings.Contains(b, `class="tag good" title="YARS_TEST_AI_KEY"`) {
		t.Fatalf("env key not in use at config.yaml's address:\n%s", b)
	}
	// Test without rules configured: a failed state, no network
	if rec := e.do(t, "dora", "POST", "/admin/ai/test", url.Values{}, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `class="tag bad"`) {
		t.Fatalf("test %d", rec.Code)
	}
	// "Off" clears the provider
	e.do(t, "dora", "POST", "/admin/ai", url.Values{"provider": {"off"}}, nil)
	if v, _ := d.Setting("ai.provider"); v != "off" {
		t.Fatalf("provider %q", v)
	}
}

// The AI settings are saved all or none, with their line in the audit log: a
// save that breaks off leaves no new address with the old key.
func TestAdminAISavedWhole(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	form := url.Values{"provider": {"openai"}, "base_url": {"https://api.example.com/v1"}, "model": {"m1"}, "key": {"sk-live-0123456789abcdef3f2a"},
		"price_in": {"3"}, "price_out": {"15"}, "limit": {"20"}}
	if rec := e.do(t, "dora", "POST", "/admin/ai", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d %s", rec.Code, rec.Body)
	}
	if l, _ := d.AuditLog(1); len(l) != 1 || l[0].Actor != "dora" || l[0].Action != "settings.ai" || l[0].Detail != "openai https://api.example.com/v1 m1 key …3f2a price 3/15 limit 20" {
		t.Fatalf("audit %+v", l)
	}
	was, err := d.Settings("ai.")
	if err != nil || len(was) != 8 { // the form's seven and what the key is for
		t.Fatalf("%d settings, %v", len(was), err)
	}
	if _, err := d.Exec("CREATE TRIGGER boom BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	other := url.Values{"provider": {"anthropic"}, "base_url": {"https://other.example.com"}, "model": {"m2"}, "key": {"sk-live-another-one-9z9z"}}
	if rec := e.do(t, "dora", "POST", "/admin/ai", other, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("a save without its audit line: %d", rec.Code)
	}
	if now, err := d.Settings("ai."); err != nil || !maps.Equal(now, was) {
		t.Errorf("a part was saved (%v): provider %q, model %q", err, now["ai.provider"], now["ai.model"])
	}
}

// Enter in a field presses the form's first submit button: on Admin › AI that
// is Save. Test, before it, belongs to a form of its own, which stands outside
// (the browser drops a form in a form).
func TestAdminAIEnterSaves(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/ai", nil, nil).Body.String()
	form := between(b, `<form class="panel" method="post" action="/admin/ai">`, "</form>")
	if !regexp.MustCompile(`<button class="btn secondary w128" form="ai-test">Test</button>\s*<button class="btn save w128">Save</button>`).MatchString(form) || strings.Contains(form, "formaction") {
		t.Fatalf("the form's buttons:\n%s", form)
	}
	const test = `<form id="ai-test" method="post" action="/admin/ai/test" hidden></form>`
	if !strings.Contains(b, test) || strings.Contains(form, `id="ai-test"`) {
		t.Fatalf("Test has no form beside the fields' form:\n%s", b)
	}
}

// healthRow is the Health table's row for a check.
func healthRowOf(t *testing.T, b, name string) string {
	t.Helper()
	i := strings.Index(b, ">"+name+"<")
	if i < 0 {
		t.Fatalf("no %s row:\n%s", name, b)
	}
	return b[i : i+strings.Index(b[i:], "</tr>")]
}

// D24: one button checks everything; it replaces Check again.
func TestRunIntegrityButton(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	head := between(b, "<h2>Health", `<div class="pbody`)
	if !strings.Contains(head, `<form method="post" action="/admin/system/check"><button class="btn save sm w128">Run integrity</button></form>`) || strings.Contains(b, "Check again") {
		t.Fatalf("Health head:\n%s", head)
	}
	// a page load runs no fsck: the row says so
	if row := healthRowOf(t, b, "Git repositories"); !strings.Contains(row, `<span class="tag off">Not run</span>`) {
		t.Fatalf("git row on a page load:\n%s", row)
	}
	if row := healthRowOf(t, b, "Database integrity"); !strings.Contains(row, "quick_check ok") {
		t.Fatalf("database row on a page load:\n%s", row)
	}
}

// D24: Run integrity checks every repository and the whole database.
func TestRunIntegrityRunsFsck(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("run %d", rec.Code)
	}
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	row := healthRowOf(t, b, "Git repositories")
	if !strings.Contains(row, `<span class="tag good">OK</span>`) || !strings.Contains(row, `title="2 repos">2 repos<`) {
		t.Fatalf("git row:\n%s", row)
	}
	if dbRow := healthRowOf(t, b, "Database integrity"); !strings.Contains(dbRow, "integrity_check ok") {
		t.Fatalf("database row:\n%s", dbRow)
	}
	if i, j := strings.Index(b, ">Database integrity<"), strings.Index(b, ">Git repositories<"); i > j {
		t.Fatal("Git repositories is not after Database integrity")
	}
}

// D24: a repository that lost an object is named.
func TestRunIntegrityReportsBrokenRepo(t *testing.T) {
	e := setup(t)
	repo := filepath.Join(e.dir, "engagements", "acme")
	blob := testgit.Run(t, repo, "rev-parse", "HEAD:findings/"+fdir+"/finding.md")
	if err := os.Remove(filepath.Join(repo, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil)
	row := healthRowOf(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), "Git repositories")
	if !strings.Contains(row, `<span class="tag bad">Error</span>`) || !strings.Contains(row, `title="acme">acme<`) || !strings.Contains(row, "missing blob "+blob) {
		t.Fatalf("git row with a broken repository:\n%s", row)
	}
}

// Run integrity compares the database with the files: rows of a finding no
// folder holds and an approval given for other text are counted and named
// by their IDs; neither is an error. A page load does not run it.
func TestRunIntegrityComparesDatabaseWithFiles(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	if row := healthRowOf(t, b, "Database and files"); !strings.Contains(row, `<span class="tag off">Not run</span>`) {
		t.Fatalf("row on a page load:\n%s", row)
	}
	if i, j := strings.Index(b, ">Git repositories<"), strings.Index(b, ">Database and files<"); i > j {
		t.Fatal("Database and files is not after Git repositories")
	}
	st := e.srv.Store
	ref, err := st.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	fid := ref.F.Meta.ID
	p := filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "finding.md")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DB().TxFor("acme", func(tx *db.Tx) error {
		if err := tx.PutState("acme", fid, db.State{Status: "complete", ApprovedHash: store.ApprovalHash(raw)}); err != nil {
			return err
		}
		return tx.PutState("acme", "F-099", db.State{Status: "verification"})
	}); err != nil {
		t.Fatal(err)
	}
	check := func() string {
		t.Helper()
		if rec := e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("run %d", rec.Code)
		}
		return healthRowOf(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), "Database and files")
	}
	row := check()
	for _, want := range []string{`<span class="tag good">OK</span>`, `title="1 finding · 1 row without a finding">`, `title="acme/F-099">acme/F-099<`} {
		if !strings.Contains(row, want) {
			t.Fatalf("row lacks %s:\n%s", want, row)
		}
	}
	// the approved finding's file changes outside YARS: its approval is for
	// other text
	if err := os.WriteFile(p, append(raw, []byte("\nmore\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	row = check()
	for _, want := range []string{`<span class="tag good">OK</span>`, `title="1 finding · 1 row without a finding · 1 approval for other text">`, `title="acme/F-099, acme/` + fid + `">`} {
		if !strings.Contains(row, want) {
			t.Fatalf("row lacks %s:\n%s", want, row)
		}
	}
	if strings.Contains(row, fdir) {
		t.Fatalf("the row names a folder:\n%s", row)
	}
	// a finding.md that does not parse is an error, named by its ID
	if err := os.WriteFile(p, []byte("no front matter\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	row = check()
	for _, want := range []string{`<span class="tag bad">Error</span>`, `title="1 unreadable finding">`, `title="acme/` + fid + `">`} {
		if !strings.Contains(row, want) {
			t.Fatalf("row lacks %s:\n%s", want, row)
		}
	}
}

// Before any Run integrity the row shows what the start's pass found: a
// write it replayed, and as a warning a journal row it could not use.
func TestHealthShowsTheStartsCompare(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	ref, err := st.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	fid := ref.F.Meta.ID
	// a row for a digest the file never had
	if err := st.DB().PutIntent(db.Intent{Eng: "acme", Fid: fid, Kind: db.IntentCarry, Old: strings.Repeat("ab", 32), New: strings.Repeat("cd", 32)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Recover(); err != nil {
		t.Fatal(err)
	}
	row := healthRowOf(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), "Database and files")
	for _, want := range []string{`<span class="tag warn">Warning</span>`, `title="1 finding · 1 journal row not replayed">`, `title="start · acme/` + fid + `">`} {
		if !strings.Contains(row, want) {
			t.Fatalf("row lacks %s:\n%s", want, row)
		}
	}
	// Run integrity replaces it with a compare of now
	e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil)
	row = healthRowOf(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), "Database and files")
	if !strings.Contains(row, `<span class="tag good">OK</span>`) || !strings.Contains(row, `title="1 finding">`) || strings.Contains(row, "start") {
		t.Fatalf("row after Run integrity:\n%s", row)
	}
}

// A journal row the start could not use stays in the row when the compare
// also found an error: a finding.md that does not read hides nothing.
func TestHealthStartErrorKeepsTheJournalRows(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	ref, err := st.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	fid := ref.F.Meta.ID
	if err := st.DB().PutIntent(db.Intent{Eng: "acme", Fid: fid, Kind: db.IntentCarry, Old: strings.Repeat("ab", 32), New: strings.Repeat("cd", 32)}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "finding.md"), []byte("no front matter\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Recover(); err != nil {
		t.Fatal(err)
	}
	row := healthRowOf(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), "Database and files")
	for _, want := range []string{`<span class="tag bad">Error</span>`, `title="1 unreadable finding · 1 journal row not replayed">`, `title="start · acme/` + fid + `, acme/` + fid + `">`} {
		if !strings.Contains(row, want) {
			t.Fatalf("row lacks %s:\n%s", want, row)
		}
	}
}

// A start that found nothing shows the count alone, and a replayed write
// is named.
func TestHealthStartResultWords(t *testing.T) {
	for _, c := range []struct {
		res                   store.Integrity
		state, result, detail string
	}{
		{store.Integrity{Findings: 3}, "good", "3 findings", "start"},
		{store.Integrity{Findings: 3, Replayed: []string{"acme/F-001"}}, "good", "3 findings · 1 write replayed", "start · acme/F-001"},
		{store.Integrity{Findings: 2, Replayed: []string{"acme/F-001"}, Unreplayed: []string{"acme/F-002", "beta/F-001"}, NoFinding: []string{"acme/F-009"}},
			"warn", "2 findings · 1 write replayed · 2 journal rows not replayed · 1 row without a finding", "start · acme/F-001, acme/F-002, beta/F-001, acme/F-009"},
		{store.Integrity{Findings: 2, Unreadable: []string{"acme/F-002"}, Duplicate: []string{"acme/F-001"}, Unreplayed: []string{"acme/F-003"}},
			"bad", "1 unreadable finding · 1 duplicate ID · 1 journal row not replayed", "start · acme/F-002, acme/F-001, acme/F-003"},
		{store.Integrity{Findings: 2, Duplicate: []string{"acme/F-001"}, Replayed: []string{"acme/F-004"}},
			"bad", "1 duplicate ID · 1 write replayed", "start · acme/F-001, acme/F-004"},
		{store.Integrity{Findings: 9, NoFinding: []string{"a/F-1", "a/F-2", "a/F-3", "a/F-4"}, Drifted: []string{"a/F-5", "a/F-6", "a/F-7"}},
			"good", "9 findings · 4 rows without a finding · 3 approvals for other text", "start · a/F-1, a/F-2, a/F-3, a/F-4, a/F-5 and 2 more"},
	} {
		h := atStart(compareResult(c.res))
		detail := h.detailFor(func(string) bool { return true })
		if h.State != c.state || h.Result != c.result || detail != c.detail {
			t.Errorf("%+v:\n got %s | %s | %s\nwant %s | %s | %s", c.res, h.State, h.Result, detail, c.state, c.result, c.detail)
		}
	}
}

func TestAdminHealth(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	for _, want := range []string{`<th class="c-check">Check</th><th class="c-state">Status</th><th class="c-result">Result</th><th>Detail</th>`,
		">Rules<", ">Destinations<", ">pandoc &#43; PDF engine<", ">Git server repos<", ">AI provider<", ">Disk free<", ">Database integrity<",
		`class="tag good"`, `href="/admin/rules"`, `href="/admin/ai"`} {
		if !strings.Contains(b, want) {
			t.Fatalf("health lacks %q:\n%s", want, b)
		}
	}
	// the board's order
	if i, j, k := strings.Index(b, `<a class="lk" href="/admin/rules">Rules</a>`), strings.Index(b, ">Destinations<"), strings.Index(b, ">Git server repos<"); !(i < j && j < k) {
		t.Fatalf("order %d %d %d", i, j, k)
	}
	// exporting off: both rows say so
	for _, name := range []string{">Destinations<", ">pandoc &#43; PDF engine<"} {
		if !strings.Contains(between(b, name, "</tr>"), `<span class="tag off">Off</span>`) {
			t.Fatalf("%s with exporting off:\n%s", name, between(b, name, "</tr>"))
		}
	}
	// an invalid rule is an error
	e.rules(t, "- id: bad-level\n  target: title\n  regex_forbid: x\n  level: critical\n", nil)
	e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil)
	b = e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	if r := between(b, `<a class="lk" href="/admin/rules">Rules</a>`, "</tr>"); !strings.Contains(r, `<span class="tag bad">Error</span>`) || !strings.Contains(r, "1 invalid") {
		t.Fatalf("invalid rule:\n%s", r)
	}
}

// With exporting on, Destinations lists them and the pandoc row has the
// version of pandoc.
func TestAdminHealthExport(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, "#!/bin/sh\necho pandoc 3.1.11\necho Features: +server\n")
	e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil)
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	if r := between(b, ">Destinations<", "</tr>"); !strings.Contains(r, `<span class="tag good">OK</span>`) || !strings.Contains(r, "Confluence HTML, Client report (DOCX)") {
		t.Fatalf("destinations with exporting on:\n%s", r)
	}
	if r := between(b, ">pandoc &#43; PDF engine<", "</tr>"); !strings.Contains(r, "pandoc 3.1.11") || strings.Contains(r, "Features") {
		t.Fatalf("pandoc with exporting on:\n%s", r)
	}
}

// rowForm is the first form in the row of user on an admin page: where it goes
// and its hidden fields.
func rowForm(t *testing.T, b, user string) (string, url.Values) {
	t.Helper()
	row := between(b, `<td class="strong clip">`+user+`</td>`, "</tr>")
	m := regexp.MustCompile(`<form method="post" action="([^"]+)">`).FindStringSubmatch(row)
	if m == nil {
		t.Fatalf("no form in the row of %s:\n%s", user, row)
	}
	f := url.Values{}
	for _, h := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`).FindAllStringSubmatch(row, -1) {
		f.Set(h[1], html.UnescapeString(h[2]))
	}
	return m[1], f
}

// Revoke on a page that is not the newest ends the session or token it shows,
// or none: another one that came since stays. The row in Activity names whose
// it was.
func TestRevokeEndsWhatIsShown(t *testing.T) {
	e := setup(t)
	last := func(action string) db.AuditEntry {
		t.Helper()
		rows := e.auditOf(t, action)
		if len(rows) == 0 {
			t.Fatalf("no row %s", action)
		}
		return rows[0]
	}
	alive := func(user string) bool { return e.do(t, user, "GET", "/settings", nil, nil).Code == http.StatusOK }
	sessions := func(user string) (string, url.Values) {
		return rowForm(t, between(e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String(), `id="sessions"`, "</section>"), user)
	}
	e.loginAs(t, "bob", "pw")
	path, f := sessions("bob")
	e.do(t, "bob", "POST", "/logout", nil, nil)
	e.loginAs(t, "carol", "pw")
	if rec := e.do(t, "dora", "POST", path, f, nil); rec.Code != http.StatusNotFound || !alive("carol") {
		t.Errorf("a session that ended: %d, carol is signed in: %v", rec.Code, alive("carol"))
	}
	path, f = sessions("carol")
	if rec := e.do(t, "dora", "POST", path, f, nil); rec.Code != http.StatusSeeOther || alive("carol") {
		t.Errorf("carol's session: %d, she is signed in: %v", rec.Code, alive("carol"))
	}
	if a := last("session.revoke"); a.Actor != "dora" || a.Target != "carol" {
		t.Errorf("the row: %+v", a)
	}

	add := func(user string) {
		t.Helper()
		if _, _, err := e.srv.Tokens.Create(user, user, db.TokenSpec{Name: "t", Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}}); err != nil {
			t.Fatal(err)
		}
	}
	left := func(user string) int {
		t.Helper()
		l, err := e.srv.Store.DB().UserTokens(user)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	tokens := func(user string) (string, url.Values) {
		return rowForm(t, e.do(t, "dora", "GET", "/admin/tokens", nil, nil).Body.String(), user)
	}
	add("bob")
	path, f = tokens("bob")
	if _, err := e.srv.Store.DB().Exec("DELETE FROM tokens"); err != nil {
		t.Fatal(err)
	}
	add("alice")
	if rec := e.do(t, "dora", "POST", path, f, nil); rec.Code != http.StatusNotFound || left("alice") != 1 {
		t.Errorf("a token that is gone: %d, alice has %d", rec.Code, left("alice"))
	}
	if rec := e.do(t, "dora", "POST", path, url.Values{}, nil); rec.Code != http.StatusNotFound || left("alice") != 1 {
		t.Errorf("a form that does not name the ending: %d, alice has %d", rec.Code, left("alice"))
	}
	path, f = tokens("alice")
	if rec := e.do(t, "dora", "POST", path, f, nil); rec.Code != http.StatusSeeOther || left("alice") != 0 {
		t.Errorf("alice's token: %d, she has %d", rec.Code, left("alice"))
	}
	if a := last("token.revoke"); a.Actor != "dora" || a.Target != "alice" {
		t.Errorf("the row: %+v", a)
	}
}

func TestAdminActivity(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String()
	for _, want := range []string{"<th class=\"c-time\">Time</th>", ">login<", "Sessions"} {
		if !strings.Contains(b, want) {
			t.Fatalf("activity lacks %q", want)
		}
	}
	if b := e.do(t, "dora", "GET", "/admin/activity?actor=bob", nil, nil).Body.String(); strings.Contains(b, `<td class="clip">alice</td>`) {
		t.Fatal("actor filter ignored")
	}
	// revoke alice's session
	ss, _ := e.srv.Store.DB().Sessions()
	id := ""
	for _, s := range ss {
		if s.User == "alice" {
			id = s.ID
		}
	}
	if rec := e.do(t, "dora", "POST", "/admin/activity/sessions/"+id+"/revoke", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("revoke session %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/", nil, nil); rec.Code != http.StatusSeeOther {
		t.Fatal("revoked session still works")
	}
	// revoke anyone's token
	_, info, err := auth.NewTokens(e.srv.Store.DB()).Create("bob", "bob", db.TokenSpec{Name: "t", Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}})
	if err != nil {
		t.Fatal(err)
	}
	if b := e.do(t, "dora", "GET", "/admin/tokens", nil, nil).Body.String(); !strings.Contains(b, "…"+info.Last4) || !strings.Contains(b, ">Tokens · 1<") {
		t.Fatal("token not listed")
	}
	if rec := e.do(t, "dora", "POST", "/admin/activity/tokens/"+strconv.FormatInt(info.ID, 10)+"/revoke", url.Values{"ending": {info.Last4}}, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/tokens" {
		t.Fatalf("revoke token %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if l, _ := e.srv.Store.DB().UserTokens("bob"); len(l) != 0 {
		t.Fatal("token not revoked")
	}
}
