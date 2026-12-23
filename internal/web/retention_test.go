package web

import (
	"errors"
	"net/http"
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

func retentionForm(audit, runs, sessions string) url.Values {
	return url.Values{"audit_days": {audit}, "check_run_days": {runs}, "session_days": {sessions}}
}

// D24: the Retention panel saves the three settings, audited; a value out
// of 0–3650 answers 400 and stores nothing.
func TestRetentionFormSaves(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	p := between(b, `<form class="panel sys" id="retention"`, "</form>")
	for _, want := range []string{`action="/admin/system/retention"`, `<h2>Retention</h2>`, `name="audit_days" min="0" max="3650" value="0"`,
		`name="check_run_days" min="0" max="3650" value="90"`, `name="session_days" min="0" max="3650" value="14"`, `class="btn save sm w96">Save</button>`,
		`<span class="sl">Last prune</span><span class="sv" title="">—</span>`} {
		if !strings.Contains(p, want) {
			t.Fatalf("panel lacks %s:\n%s", want, p)
		}
	}
	if i, j := strings.Index(b, `id="backup"`), strings.Index(b, `id="retention"`); i < 0 || j < i {
		t.Fatal("Retention is not after Backup")
	}
	if rec := e.do(t, "dora", "POST", "/admin/system/retention", retentionForm("365", "30", "7"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	if r, _ := d.Retention(); r != (db.Retention{AuditDays: 365, CheckRunDays: 30, SessionDays: 7}) {
		t.Fatalf("stored %+v", r)
	}
	if l, _ := d.AuditLog(1); len(l) != 1 || l[0].Action != "setting.retention" || l[0].Actor != "dora" {
		t.Fatalf("audit %+v", l)
	}
	for bad, says := range map[*url.Values]string{
		{"audit_days": {"-1"}, "check_run_days": {"30"}, "session_days": {"7"}}:    "Audit log: 0 to 3650 days",
		{"audit_days": {"365"}, "check_run_days": {"4000"}, "session_days": {"7"}}: "Check runs: 0 to 3650 days",
		{"audit_days": {"365"}, "check_run_days": {"30"}, "session_days": {"x"}}:   "Sessions: 0 to 3650 days",
	} {
		rec := e.do(t, "dora", "POST", "/admin/system/retention", *bad, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(between(rec.Body.String(), `id="retention"`, "</form>"), `title="`+says+`">`+says+`</span>`) {
			t.Fatalf("bad %v: %d\n%s", *bad, rec.Code, between(rec.Body.String(), `id="retention"`, "</form>"))
		}
	}
	if r, _ := d.Retention(); r != (db.Retention{AuditDays: 365, CheckRunDays: 30, SessionDays: 7}) {
		t.Fatalf("a refused form stored %+v", r)
	}
	// the refused field takes the focus, so the browser shows the panel
	rec := e.do(t, "dora", "POST", "/admin/system/retention", retentionForm("365", "4000", "7"), nil)
	if !strings.Contains(rec.Body.String(), `name="check_run_days" min="0" max="3650" value="30" autofocus>`) {
		t.Fatalf("the refused field is not focused:\n%s", between(rec.Body.String(), `id="retention"`, "</form>"))
	}
	if rec := e.do(t, "alice", "POST", "/admin/system/retention", retentionForm("1", "1", "1"), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin %d", rec.Code)
	}
}

// The Settings choice of Admin › Activity shows a change of the retention,
// which is stored as setting.retention.
func TestActivitySettingsFilter(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "dora", "POST", "/admin/system/retention", retentionForm("365", "30", "7"), nil); rec.Code != http.StatusSeeOther {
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
