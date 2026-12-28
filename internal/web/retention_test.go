package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// retentionForm is the panel's form with these numbers, on the page of a server
// where nobody has changed them yet.
func retentionForm(audit, runs, sessions, archive string) url.Values {
	return url.Values{"base": {db.Retention{CheckRunDays: 90, SessionDays: 14}.Base()},
		"audit_days": {audit}, "check_run_days": {runs}, "session_days": {sessions}, "archive_days": {archive}}
}

// D24: the Retention panel saves the four settings, audited; a value out
// of 0–3650 answers 400 and stores nothing.
func TestRetentionFormSaves(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	p := between(b, `<form class="panel sys" id="retention"`, "</form>")
	for _, want := range []string{`action="/admin/system/retention"`, `<h2>Retention</h2>`, `name="audit_days" min="0" max="3650" value="0"`,
		`name="check_run_days" min="0" max="3650" value="90"`, `name="session_days" min="0" max="3650" value="14"`, `name="archive_days" min="0" max="3650" value="0"`,
		`<span class="sl">Archived engagements</span>`, `class="btn save sm w96">Save</button>`,
		`<div class="st"><span class="sl">Due in 7 days</span><span class="sv">0</span></div>`,
		`<span class="sl">Last prune</span><span class="sv" title="">—</span>`} {
		if !strings.Contains(p, want) {
			t.Fatalf("panel lacks %s:\n%s", want, p)
		}
	}
	if i, j := strings.Index(b, `id="backup"`), strings.Index(b, `id="retention"`); i < 0 || j < i {
		t.Fatal("Retention is not after Backup")
	}
	if rec := e.do(t, "dora", "POST", "/admin/system/retention", retentionForm("365", "30", "7", "90"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	stored, _ := d.Retention()
	if stored.ArchiveFrom.IsZero() || stored != (db.Retention{AuditDays: 365, CheckRunDays: 30, SessionDays: 7, ArchiveDays: 90, ArchiveFrom: stored.ArchiveFrom}) {
		t.Fatalf("stored %+v", stored)
	}
	if l, _ := d.AuditLog(1); len(l) != 1 || l[0].Action != "setting.retention" || l[0].Actor != "dora" || l[0].Detail != "audit 365 · check runs 30 · sessions 7 · archived engagements 90" {
		t.Fatalf("audit %+v", l)
	}
	const archive = "Archived engagements: 0, or 30 to 3650 days"
	old := retentionForm("365", "30", "7", "")
	old.Del("archive_days") // a page opened before the upgrade
	for _, tc := range []struct {
		form url.Values
		says string
	}{
		{retentionForm("-1", "30", "7", "90"), "Audit log: 0 to 3650 days"},
		{retentionForm("365", "4000", "7", "90"), "Check runs: 0 to 3650 days"},
		{retentionForm("365", "30", "x", "90"), "Sessions: 0 to 3650 days"},
		{retentionForm("365", "30", "x", "5"), "Sessions: 0 to 3650 days"}, // the first one is named
		{retentionForm("10", "30", "7", "5"), archive},
		{retentionForm("10", "30", "7", "3651"), archive},
		{retentionForm("10", "30", "7", "-30"), archive},
		{old, archive},
	} {
		rec := e.do(t, "dora", "POST", "/admin/system/retention", tc.form, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(between(rec.Body.String(), `id="retention"`, "</form>"), `title="`+tc.says+`">`+tc.says+`</span>`) {
			t.Fatalf("bad %v: %d\n%s", tc.form, rec.Code, between(rec.Body.String(), `id="retention"`, "</form>"))
		}
	}
	if r, _ := d.Retention(); r != stored {
		t.Fatalf("a refused form stored %+v", r)
	}
	// the refused field takes the focus, so the browser shows the panel
	for field, form := range map[string]url.Values{
		`name="check_run_days" min="0" max="3650" value="4000"`: retentionForm("365", "4000", "7", "90"),
		`name="archive_days" min="0" max="3650" value="5"`:      retentionForm("365", "30", "7", "5"),
	} {
		rec := e.do(t, "dora", "POST", "/admin/system/retention", form, nil)
		if !strings.Contains(rec.Body.String(), field+` autofocus>`) {
			t.Fatalf("%s is not focused:\n%s", field, between(rec.Body.String(), `id="retention"`, "</form>"))
		}
	}
	if rec := e.do(t, "alice", "POST", "/admin/system/retention", retentionForm("1", "1", "1", "0"), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin %d", rec.Code)
	}
}

// Another admin saved other numbers while the page was open: nothing is written
// over them. What was typed stays, and a second Save goes through.
func TestRetentionSaveStale(t *testing.T) {
	e := setup(t)
	panel := func(rec *httptest.ResponseRecorder) string {
		return between(rec.Body.String(), `id="retention"`, "</form>")
	}
	page := func() string { t.Helper(); return panel(e.do(t, "dora", "GET", "/admin/system", nil, nil)) }
	save := func(base, sessions, archive string) (int, string) {
		t.Helper()
		form := retentionForm("0", "90", sessions, archive)
		form.Set("base", base)
		rec := e.do(t, "dora", "POST", "/admin/system/retention", form, nil)
		return rec.Code, panel(rec)
	}
	stored := func(when string, sessions, archive int) {
		t.Helper()
		if r, err := e.srv.Store.DB().Retention(); err != nil || r.SessionDays != sessions || r.ArchiveDays != archive {
			t.Errorf("%s: sessions %d, archived engagements %d, want %d and %d (%v)", when, r.SessionDays, r.ArchiveDays, sessions, archive, err)
		}
	}
	if code, _ := save(valueOf(page(), "base"), "14", "90"); code != http.StatusSeeOther {
		t.Fatalf("the first save: %d", code)
	}
	old := valueOf(page(), "base")
	if code, _ := save(old, "14", "0"); code != http.StatusSeeOther {
		t.Fatalf("the other admin's save: %d", code)
	}
	code, p := save(old, "7", "90")
	stored("a save of the old page", 14, 0)
	if code != http.StatusConflict {
		t.Fatalf("a save of the old page: %d", code)
	}
	const stale = "The retention changed since you read it"
	wantAll(t, "the refused panel", p, `title="`+stale+`">`+stale+`</span>`, " autofocus>", `name="session_days" min="0" max="3650" value="7"`,
		`name="archive_days" min="0" max="3650" value="90"`)
	if now := valueOf(page(), "base"); now == old || valueOf(p, "base") != now {
		t.Errorf("the refused panel is on %q, the page now on %q", valueOf(p, "base"), now)
	}

	// a number that is refused does not make the page a newer one
	code, bad := save(old, "7", "5")
	if code != http.StatusBadRequest || valueOf(bad, "base") != old {
		t.Errorf("a refused number: %d, on %q, want %q", code, valueOf(bad, "base"), old)
	}
	// nor is a page without a base taken for a new one: it was opened before an upgrade
	if code, _ := save("", "7", "90"); code != http.StatusConflict {
		t.Errorf("a save without a base: %d", code)
	}
	stored("after the refusals", 14, 0)

	if code, _ := save(valueOf(p, "base"), "7", "90"); code != http.StatusSeeOther {
		t.Errorf("the second save: %d", code)
	}
	stored("the second save", 7, 90)
}

// The Settings choice of Admin › Activity shows a change of the retention,
// which is stored as setting.retention.
func TestActivitySettingsFilter(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "dora", "POST", "/admin/system/retention", retentionForm("365", "30", "7", "0"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d", rec.Code)
	}
	for action, shown := range map[string]bool{"settings": true, "login": false} {
		log := between(e.do(t, "dora", "GET", "/admin/activity?action="+action, nil, nil).Body.String(), `id="log"`, "</section>")
		if log == "" || strings.Contains(log, "setting.retention") != shown {
			t.Errorf("%s: the row is shown: %v\n%s", action, !shown, log)
		}
	}
}

// Close returns only once the daily run in progress has ended: the database
// closes next, and the worker holds the server. The run finishes its prune
// and begins no token notices.
func TestCloseWaitsForTheDailyRun(t *testing.T) {
	e := setup(t)
	lg, logged := logs.NewRecorder()
	srv := &Server{Store: e.srv.Store, Index: e.srv.Index, Auth: e.srv.Auth, Cfg: e.srv.Cfg, Logger: lg}
	srv.dailyMu.Lock() // the worker's first run waits for it
	srv.Handler()
	closed := make(chan struct{})
	go func() { srv.Close(); close(closed) }()
	<-srv.stop // the stop has begun
	select {
	case <-closed:
		t.Error("Close did not wait for the daily run")
	case <-time.After(50 * time.Millisecond):
	}
	srv.dailyMu.Unlock()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return after the daily run")
	}
	if len(logged.With("retention: the daily prune finished")) != 1 || len(logged.With("token notices: the daily run finished")) != 0 {
		t.Fatalf("the daily run of the stop:\n%s", logged.Text())
	}
}

// The daily run ends a deletion whose files could not be removed.
func TestDailyFinishesDeletions(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	dora := config.User{Username: "dora", Role: "director"}
	if err := errors.Join(st.CreateEngagement(store.Engagement{ID: "old", Name: "Old"}, dora.GitAuthor()), st.Archive("old", dora)); err != nil {
		t.Fatal(err)
	}
	m, err := st.EngMeta("old")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEngagement("old", m.ArchivedAt, func() (config.User, error) { return dora, nil }); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(e.dir, ".yars", "evidence", "old", "late")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	e.srv.daily(st.DB())
	if _, err := os.Stat(filepath.Dir(left)); !os.IsNotExist(err) {
		t.Errorf("the evidence folder is still there: %v", err)
	}
}

// retain archives acme as of a year ago and sets the archive days as of some
// days ago.
func (e *env) retain(t *testing.T, days, daysAgo int) {
	t.Helper()
	d := e.srv.Store.DB()
	at := func(n int) string { return time.Now().AddDate(0, 0, -n).UTC().Format(time.RFC3339) }
	e.archivedAt(t, "acme")
	_, err := d.Exec("UPDATE engagement_meta SET archived_at = ? WHERE eng = 'acme'", at(365))
	if err := errors.Join(err, d.SetRetention(db.Retention{ArchiveDays: days}), d.SetSetting(db.RetainArchiveFromKey, at(daysAgo))); err != nil {
		t.Fatal(err)
	}
	e.srv.Store.Invalidate("")
}

// firstDaily waits for the daily run that the server's start began.
func (e *env) firstDaily(t *testing.T) {
	t.Helper()
	for range 10000 {
		if len(e.log.With("token notices: the daily run finished"))+len(e.log.With("retention: the daily prune finished")) >= 2 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no daily run:\n%s", e.log.Text())
}

// due is the panel's count of the engagements that go within a week.
func (e *env) due(t *testing.T) string {
	t.Helper()
	p := between(e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), `id="retention"`, "</form>")
	_, after, _ := strings.Cut(p, `Due in 7 days</span><span class="sv">`)
	n, _, _ := strings.Cut(after, "</span>")
	return n
}

// The daily run deletes an engagement whose archive days are over, once the
// grace is over too; the panel counts it before.
func TestRetentionDeletesArchived(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	if err := st.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	if err := st.Archive("beta", wDora); err != nil {
		t.Fatal(err)
	}
	e.firstDaily(t)
	e.retain(t, 0, 8)
	if n := e.due(t); n != "0" {
		t.Errorf("without a number %q are due", n)
	}
	e.retain(t, 90, 6)
	if n := e.due(t); n != "1" {
		t.Errorf("in the grace %q are due", n)
	}
	e.srv.daily(st.DB())
	e.stillThere(t, "in the grace")
	e.retain(t, 90, 8)
	if n := e.due(t); n != "1" {
		t.Errorf("after the grace %q are due", n)
	}
	e.srv.daily(st.DB())
	if r, ok, err := st.DB().DeletedEngagement("acme"); err != nil || !ok || r.DeletedBy != "yars" || r.Finished == "" {
		t.Errorf("record %+v %v %v", r, ok, err)
	}
	if _, err := st.Engagement("beta"); err != nil {
		t.Errorf("the one archived today: %v", err)
	}
	if n := e.due(t); n != "0" {
		t.Errorf("after the run %q are due", n)
	}
	var said []string
	for _, r := range e.log.With("retention: the daily prune finished") {
		said = append(said, r.Str("engagements"))
	}
	if strings.Join(said, " ") != "0 0 1" {
		t.Errorf("the daily lines say %q:\n%s", said, e.log.Text())
	}
	if l, _, _ := st.DB().AuditQuery(db.AuditFilter{Action: "eng.delete", Limit: 5}); len(l) != 1 || l[0].Actor != "yars" || l[0].Target != "acme" {
		t.Errorf("audit %+v", l)
	}
}

// A stop of the server deletes nothing more.
func TestDailyStopDeletesNothing(t *testing.T) {
	e := setup(t)
	e.firstDaily(t)
	e.retain(t, 90, 8)
	srv := &Server{Store: e.srv.Store, Index: e.srv.Index, Auth: e.srv.Auth, Cfg: e.srv.Cfg}
	srv.dailyMu.Lock() // the worker's first run waits for it
	srv.Handler()
	closed := make(chan struct{})
	go func() { srv.Close(); close(closed) }()
	<-srv.stop
	srv.dailyMu.Unlock()
	<-closed
	e.stillThere(t, "after the stop")
}

// The bar of an archived engagement says when it is deleted, to everyone who
// reads it.
func TestArchiveBarDate(t *testing.T) {
	e := setup(t)
	bar := func(user, path string) string {
		t.Helper()
		b := between(e.do(t, user, "GET", path, nil, nil).Body.String(), `<div class="archbar"`, "</div>")
		if b == "" {
			t.Fatalf("no bar on %s", path)
		}
		return b
	}
	e.retain(t, 0, 0)
	if b := bar("dora", "/e/acme"); strings.Contains(b, "Deletes") {
		t.Errorf("a date without a number:\n%s", b)
	}
	e.retain(t, 90, 2)
	r, err := e.srv.Store.DB().Retention()
	if err != nil {
		t.Fatal(err)
	}
	want := `<span>Deletes</span> <span class="mono">` + string(timeEl(r.ArchiveFrom.AddDate(0, 0, 7), shapeDay)) + "</span>"
	for _, user := range []string{"dora", "alice"} {
		for _, path := range []string{"/e/acme", "/e/acme/overview", fpath} {
			if b := bar(user, path); !strings.Contains(b, want) {
				t.Errorf("%s on %s: no %s\n%s", user, path, want, b)
			}
		}
	}
}

// A prune that fails after it deleted something says what is gone, in Activity,
// on the panel and in the log.
func TestPruneCutOffIsAudited(t *testing.T) {
	e := setup(t)
	e.firstDaily(t)
	d := e.srv.Store.DB()
	if err := d.SetRetention(db.Retention{AuditDays: 30, CheckRunDays: 90, SessionDays: 14}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := d.Exec("INSERT INTO audit(ts, actor, action, target, detail) VALUES (?, 'dora', 'old', '', '')", time.Now().AddDate(0, 0, -40).UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	d.PutRuleResult("k", "ai", "{}")
	d.Exec("UPDATE rule_cache SET created = 1")
	if _, err := d.Exec("CREATE TRIGGER broken BEFORE DELETE ON rule_cache BEGIN SELECT RAISE(ABORT, 'broken page'); END"); err != nil {
		t.Fatal(err)
	}
	e.srv.daily(d)
	const want = "audit 3 · check runs 0 · sessions 0 · not finished"
	if l := e.auditOf(t, "retention.prune"); len(l) != 1 || l[0].Actor != "yars" || l[0].Detail != want {
		t.Errorf("audit %+v", l)
	}
	if p := between(e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), `id="retention"`, "</form>"); !strings.Contains(p, want) {
		t.Errorf("the panel:\n%s", p)
	}
	if l := e.log.With("retention: the daily prune failed"); len(l) != 1 || l[0].Str("audit") != "3" || !strings.Contains(l[0].Str("err"), "broken page") {
		t.Errorf("the log:\n%s", e.log.Text())
	}
	// one that deleted nothing before it failed has no row
	e.srv.daily(d)
	if l := e.auditOf(t, "retention.prune"); len(l) != 1 {
		t.Errorf("audit after a run without a deletion: %+v", l)
	}
}

// D24: a prune that deleted something is audited by yars, and the panel
// shows the last one.
func TestRetentionPruneAudited(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	d.AddUser(config.User{Username: "old", Role: "pentester"})
	d.CreateSession("stale", "old")
	d.Exec("UPDATE sessions SET last_seen = ? WHERE hash = 'stale'", time.Now().AddDate(0, 0, -30).UTC().Format(time.RFC3339))
	if _, err := e.srv.prune(d); err != nil {
		t.Fatal(err)
	}
	l, _, _ := d.AuditQuery(db.AuditFilter{Action: "retention.prune", Limit: 1})
	if len(l) != 1 || l[0].Actor != "yars" || l[0].Detail != "audit 0 · check runs 0 · sessions 1" {
		t.Fatalf("prune audit %+v", l)
	}
	p := between(e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), `id="retention"`, "</form>")
	if !strings.Contains(p, "audit 0 · check runs 0 · sessions 1") {
		t.Fatalf("panel after a prune:\n%s", p)
	}
	// nothing to delete: nothing audited
	e.srv.prune(d)
	if l, _, _ := d.AuditQuery(db.AuditFilter{Action: "retention.prune", Limit: 5}); len(l) != 1 {
		t.Fatalf("an empty prune was audited: %+v", l)
	}
	// stored rule results past the check runs' days count too (Q1 review)
	d.PutRuleResult("k", "ai", "{}")
	d.Exec("UPDATE rule_cache SET created = ?", time.Now().AddDate(0, 0, -91).Unix())
	if _, err := e.srv.prune(d); err != nil {
		t.Fatal(err)
	}
	if l, _, _ := d.AuditQuery(db.AuditFilter{Action: "retention.prune", Limit: 1}); len(l) != 1 || l[0].Detail != "audit 0 · check runs 0 · sessions 0 · rule results 1" {
		t.Fatalf("prune audit %+v", l)
	}
	// and so do finished webhook deliveries and read notifications; a webhook's
	// newest delivery stays
	year := time.Now().AddDate(-1, 0, 0)
	hook, _ := d.AddWebhook(db.Webhook{URL: "https://a.test/", Events: []string{"finding.updated"}, SecretEnc: "x", Enabled: true})
	for range 2 {
		id, _ := d.EnqueueDelivery(hook, "finding.updated", "{}", year)
		d.FinishAttempt(id, 200, "", time.Time{}, year)
	}
	id, _ := d.AddNotification(db.Notification{User: "old", Event: "mention"})
	d.MarkRead("old", id)
	d.Exec("UPDATE notifications SET ts = ?", year.UTC().Format(time.RFC3339))
	e.srv.daily(d)
	if l, _, _ := d.AuditQuery(db.AuditFilter{Action: "retention.prune", Limit: 1}); len(l) != 1 || l[0].Detail != "audit 0 · check runs 0 · sessions 0 · deliveries 1 · notifications 1" {
		t.Fatalf("prune audit %+v", l)
	}
	said := false
	for _, r := range e.log.With("retention: the daily prune finished") {
		said = said || r.Str("webhook_deliveries") == "1" && r.Str("notifications") == "1"
	}
	if !said {
		t.Fatalf("the daily line:\n%s", e.log.Text())
	}
	// the longest detail still stands in the panel's one line
	p = between(e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(), `id="retention"`, "</form>")
	if !strings.Contains(p, "sessions 0 · deliveries 1 · notifications 1</span>") {
		t.Fatalf("panel after a prune:\n%s", p)
	}
}
