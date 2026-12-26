package web

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/logs"
)

// t0 is when the first pass of a test runs.
var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

const srvLogin = "bot:srvkey5c2e"

// tracked is a server with acme's finding F-001 and a Jira destination.
func tracked(t *testing.T) (*env, *jiraStub) {
	t.Helper()
	e := setupSerial(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, false)
	j.statuses = map[string][2]string{}
	return e, j
}

// target is the Target of the destination dest.
func (e *env) target(t *testing.T, dest string) string {
	t.Helper()
	es, errs := export.Load(e.srv.Export.Dir)
	ex, ok := findExporter(es, dest)
	if !ok {
		t.Fatalf("no destination %s: %v", dest, errs)
	}
	return ex.Target()
}

// sentIssue remembers that a finding became the issue key at the destination
// jira.
func (e *env) sentIssue(t *testing.T, eng, id, key string) db.ExportRemote {
	t.Helper()
	target := e.target(t, "jira")
	base, _, _ := strings.Cut(target, " ")
	rm := db.ExportRemote{Destination: "jira", Eng: eng, Finding: id, Target: target, RemoteID: key, URL: base + "/browse/" + key}
	if err := e.srv.Store.DB().SetExportRemote(rm); err != nil {
		t.Fatal(err)
	}
	return rm
}

// remote is the row of a finding at the destination jira.
func (e *env) remote(t *testing.T, eng, id string) db.ExportRemote {
	t.Helper()
	rm, ok, err := e.srv.Store.DB().ExportRemote("jira", eng, id)
	if err != nil || !ok {
		t.Fatalf("no row of %s/%s: %v", eng, id, err)
	}
	return rm
}

// pass is a pass at a time after t0: how many were read and changed, and the
// keys that were asked for, which must be asked with the server's login.
func (e *env) pass(t *testing.T, j *jiraStub, after time.Duration) (read, changed int, keys string) {
	t.Helper()
	j.mu.Lock()
	j.reads = nil
	j.mu.Unlock()
	read, changed = e.srv.trackPass(context.Background(), t0.Add(after))
	var out []string
	for _, r := range j.reads {
		login, key, _ := strings.Cut(r, " ")
		if login != srvLogin {
			t.Errorf("a read as %s", login)
		}
		out = append(out, key)
	}
	return read, changed, strings.Join(out, " ")
}

func (e *env) wantPass(t *testing.T, j *jiraStub, what string, after time.Duration, read, changed int, keys string) {
	t.Helper()
	if r, c, k := e.pass(t, j, after); r != read || c != changed || k != keys {
		t.Errorf("%s: read %d, changed %d, asked %q; want %d, %d, %q", what, r, c, k, read, changed, keys)
	}
}

// The worker has the server's key alone: never a person's, and without one of
// its own it asks nothing.
func TestTrackerServerKeyOnly(t *testing.T) {
	e, j := tracked(t)
	if rec := e.do(t, "alice", "POST", "/settings/connections", map[string][]string{"service": {"jira@" + j.host()}, "key": {"alice@acme:ownkey"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("key %d", rec.Code)
	}
	e.sentIssue(t, "acme", "F-001", "PEN-1")
	j.statuses["PEN-1"] = [2]string{"In Progress", "indeterminate"}
	env := e.srv.Export.Getenv
	e.srv.Export.Getenv = func(k string) string {
		if k == "JIRA_TOKEN" {
			return ""
		}
		return env(k)
	}
	e.wantPass(t, j, "without the server's key", 0, 0, 0, "")
	if l := e.log.With("tracker: the server's key was refused"); len(l) != 0 {
		t.Errorf("no key is logged as a refused one")
	}
	e.srv.Export.Getenv = env
	e.wantPass(t, j, "with it", 0, 1, 1, "PEN-1")
	if rm := e.remote(t, "acme", "F-001"); rm.Status != "In Progress" || rm.StatusCat != "indeterminate" || rm.StatusRead != "2026-12-24T10:00:00Z" {
		t.Errorf("stored %+v", rm)
	}
	l := e.log.With("tracker: the statuses were read")
	if len(l) != 1 || l[0].Level != slog.LevelInfo || l[0].Str("read") != "1" || l[0].Str("changed") != "1" || !l[0].Has("ms") {
		t.Errorf("log:\n%s", e.log.Text())
	}
	e.srv.Export = nil
	if r, _ := e.srv.trackPass(context.Background(), t0.Add(time.Hour)); r != 0 {
		t.Error("read without exporting")
	}
}

// An open issue is read in every pass, one that is done or not there once a
// day, and every issue of an archived engagement once a day.
func TestTrackerDoneDaily(t *testing.T) {
	e, j := tracked(t)
	e.sentIssue(t, "acme", "F-001", "PEN-1")
	e.newEng(t, "beta")
	if _, err := e.srv.Store.CreateFinding("beta", "Missing HSTS", e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	e.sentIssue(t, "beta", "F-001", "PEN-2")
	j.statuses["PEN-1"], j.statuses["PEN-2"] = [2]string{"Done", "done"}, [2]string{"In Progress", "indeterminate"}
	const quarter, day = 15 * time.Minute, 24 * time.Hour
	e.wantPass(t, j, "first", 0, 2, 2, "PEN-1 PEN-2")
	e.wantPass(t, j, "soon after", 5*time.Minute, 0, 0, "")
	// the ticks of the worker are not exact to the second
	e.wantPass(t, j, "15 minutes later", quarter-time.Second, 1, 0, "PEN-2")
	e.archivedAt(t, "beta")
	e.wantPass(t, j, "archived", 2*quarter, 0, 0, "")
	e.wantPass(t, j, "a day later", day, 1, 0, "PEN-1")
	e.wantPass(t, j, "and the archived one", day+quarter, 1, 0, "PEN-2")
	// reopened in Jira: every pass again
	j.statuses["PEN-1"] = [2]string{"To Do", "new"}
	e.wantPass(t, j, "two days later", 2*day, 1, 1, "PEN-1")
	e.wantPass(t, j, "open again", 2*day+quarter, 2, 0, "PEN-2 PEN-1")
	// a clock that was set back does not stop the reads
	e.wantPass(t, j, "a clock set back", day, 2, 0, "PEN-1 PEN-2")
}

// A category Jira's documentation does not name is shown, and is not done: the
// issue is read in every pass.
func TestTrackerUnknownCategory(t *testing.T) {
	e, j := tracked(t)
	e.sentIssue(t, "acme", "F-001", "PEN-1")
	j.statuses["PEN-1"] = [2]string{"Done, says the board", "undefined"}
	e.wantPass(t, j, "first", 0, 1, 1, "PEN-1")
	if rm := e.remote(t, "acme", "F-001"); rm.Status != "Done, says the board" || rm.StatusCat != "unknown" {
		t.Errorf("stored %+v", rm)
	}
	e.wantPass(t, j, "15 minutes later", 15*time.Minute, 1, 0, "PEN-1")
	// a status without a name is not read, and keeps what was there
	j.statuses["PEN-1"] = [2]string{"", "done"}
	e.wantPass(t, j, "no name", 30*time.Minute, 0, 0, "PEN-1")
	if rm := e.remote(t, "acme", "F-001"); rm.Status != "Done, says the board" || rm.StatusRead != "2026-12-24T10:15:00Z" {
		t.Errorf("stored %+v", rm)
	}
	if l := e.log.With("tracker: a status was not read"); len(l) != 1 || l[0].Level != slog.LevelWarn || l[0].Str("destination") != "jira" || !strings.Contains(l[0].Str("err"), "no status") {
		t.Errorf("log:\n%s", e.log.Text())
	}
}

func TestTracker404NotFound(t *testing.T) {
	e, j := tracked(t)
	e.sentIssue(t, "acme", "F-001", "PEN-9")
	e.wantPass(t, j, "not there", 0, 1, 1, "PEN-9")
	if rm := e.remote(t, "acme", "F-001"); rm.Status != "" || rm.StatusCat != "notfound" || rm.StatusRead == "" {
		t.Errorf("stored %+v", rm)
	}
	e.wantPass(t, j, "15 minutes later", 15*time.Minute, 0, 0, "")
	j.statuses["PEN-9"] = [2]string{"To Do", "new"}
	e.wantPass(t, j, "a day later, there again", 24*time.Hour, 1, 1, "PEN-9")
}

// two gives acme two findings with an issue each, both read at t0 as In
// Progress.
func (e *env) two(t *testing.T, j *jiraStub) {
	t.Helper()
	if _, err := e.srv.Store.CreateFinding("acme", "Missing HSTS", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	e.sentIssue(t, "acme", "F-001", "PEN-1")
	e.sentIssue(t, "acme", "F-002", "PEN-2")
	j.statuses["PEN-1"], j.statuses["PEN-2"] = [2]string{"In Progress", "indeterminate"}, [2]string{"In Progress", "indeterminate"}
	e.wantPass(t, j, "the first pass", 0, 2, 2, "PEN-1 PEN-2")
}

// kept wants both issues of two with the status and the time of t0.
func (e *env) kept(t *testing.T, what string) {
	t.Helper()
	for _, id := range []string{"F-001", "F-002"} {
		if rm := e.remote(t, "acme", id); rm.Status != "In Progress" || rm.StatusCat != "indeterminate" || rm.StatusRead != "2026-12-24T10:00:00Z" {
			t.Errorf("%s: %+v", what, rm)
		}
	}
}

// A refused key costs one request a pass, and the last statuses stay.
func TestTracker401KeepsStatus(t *testing.T) {
	e, j := tracked(t)
	e.two(t, j)
	j.reject = srvLogin
	e.wantPass(t, j, "refused", 15*time.Minute, 0, 0, "PEN-1")
	e.kept(t, "refused")
	l := e.log.With("tracker: the server's key was refused")
	if len(l) != 1 || l[0].Level != slog.LevelWarn || l[0].Str("destination") != "jira" || l[0].Str("code") != "401" {
		t.Errorf("log:\n%s", e.log.Text())
	}
	if s := e.log.Text(); strings.Contains(s, "srvkey") || strings.Contains(s, "key expired") {
		t.Errorf("the key or Jira's words are in the log:\n%s", s)
	}
	j.reject = ""
	e.wantPass(t, j, "the key works again", 30*time.Minute, 2, 0, "PEN-1 PEN-2")
}

// three gives acme three findings with the open issues PEN-1 to PEN-3.
func (e *env) three(t *testing.T, j *jiraStub) {
	t.Helper()
	for _, title := range []string{"Two", "Three"} {
		if _, err := e.srv.Store.CreateFinding("acme", title, e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range []string{"F-001", "F-002", "F-003"} {
		key := "PEN-" + itoa(int64(i+1))
		e.sentIssue(t, "acme", id, key)
		j.statuses[key] = [2]string{"To Do", "new"}
	}
}

// A 403 can be of one issue alone: the others are read in the same pass, however
// many answer so. Only a row of them ends it for the destination, and what was
// not asked is first in the next one.
func TestTracker403DoesNotStarve(t *testing.T) {
	e, j := tracked(t)
	e.three(t, j)
	j.codes = map[string]int{"PEN-1": 403, "PEN-2": 403}
	e.wantPass(t, j, "two forbidden", 0, 1, 1, "PEN-1 PEN-2 PEN-3")
	if rm := e.remote(t, "acme", "F-001"); rm.StatusRead != "" || rm.StatusTried == "" {
		t.Errorf("stored %+v", rm)
	}
	l := e.log.With("tracker: a status was not read")
	if len(l) != 1 || l[0].Str("code") != "403" || len(e.log.With("tracker: the server's key was refused")) != 0 || strings.Contains(e.log.Text(), "Secret words") {
		t.Errorf("log:\n%s", e.log.Text())
	}
	e.srv.track.forbidden = 2
	e.wantPass(t, j, "a row of them", 15*time.Minute, 0, 0, "PEN-1 PEN-2")
	e.wantPass(t, j, "the other one first", 30*time.Minute, 1, 0, "PEN-3 PEN-1 PEN-2")
}

// A 403 that is about the login and not about an issue ends the pass, as a 401.
func TestTracker403OfTheKey(t *testing.T) {
	for what, h := range map[string][2]string{
		"a CAPTCHA":  {"X-Seraph-LoginReason", "AUTHENTICATION_DENIED"},
		"a web page": {"Content-Type", "text/html"},
	} {
		e, j := tracked(t)
		e.two(t, j)
		j.codes, j.header = map[string]int{"PEN-1": 403, "PEN-2": 403}, h
		e.wantPass(t, j, what, 15*time.Minute, 0, 0, "PEN-1")
		if l := e.log.With("tracker: the server's key was refused"); len(l) != 1 || l[0].Str("code") != "403" {
			t.Errorf("%s: log:\n%s", what, e.log.Text())
		}
	}
}

// A Jira that begins an answer and does not end it is down: one timeout a pass.
func TestTrackerStalledAnswerOnce(t *testing.T) {
	e, j := tracked(t)
	e.two(t, j)
	j.stall = true
	e.srv.Export.Timeout = 200 * time.Millisecond
	e.wantPass(t, j, "stalled", 15*time.Minute, 0, 0, "PEN-1")
	e.kept(t, "stalled")
}

// A slow Jira has a limited time in a pass, so the others get theirs; what is
// left is first in the next one.
func TestTrackerSlowJira(t *testing.T) {
	e, j := tracked(t)
	e.three(t, j)
	e.srv.track.host = time.Nanosecond
	e.wantPass(t, j, "first", 0, 1, 1, "PEN-1")
	e.wantPass(t, j, "second", 15*time.Minute, 1, 1, "PEN-2")
	e.wantPass(t, j, "third", 30*time.Minute, 1, 1, "PEN-3")
	e.srv.track.host = 0
	e.wantPass(t, j, "fast again", 45*time.Minute, 3, 0, "PEN-1 PEN-2 PEN-3")
}

// Another refusal of one issue leaves the others alone.
func TestTrackerSkipsBadIssue(t *testing.T) {
	e, j := tracked(t)
	e.two(t, j)
	j.codes = map[string]int{"PEN-1": 400}
	e.wantPass(t, j, "a bad request", 15*time.Minute, 1, 0, "PEN-1 PEN-2")
	if rm := e.remote(t, "acme", "F-001"); rm.Status != "In Progress" || rm.StatusRead != "2026-12-24T10:00:00Z" {
		t.Errorf("stored %+v", rm)
	}
	if l := e.log.With("tracker: a status was not read"); len(l) != 1 || l[0].Str("code") != "400" || l[0].Has("err") || strings.Contains(e.log.Text(), "Secret words") {
		t.Errorf("log:\n%s", e.log.Text())
	}
}

// A Jira that is down costs one request a pass.
func TestTrackerDeadServerOnce(t *testing.T) {
	e, j := tracked(t)
	e.two(t, j)
	j.fail = true
	e.wantPass(t, j, "down", 15*time.Minute, 0, 0, "PEN-1")
	e.kept(t, "down")
	e.wantPass(t, j, "still down", 30*time.Minute, 0, 0, "PEN-2") // the one that was not asked
	j.srv.Close()
	e.wantPass(t, j, "nobody there", 45*time.Minute, 0, 0, "")
	e.kept(t, "nobody there")
	if l := e.log.With("tracker: a status was not read"); len(l) != 3 || l[0].Str("code") != "500" || l[2].Str("code") != "0" || !l[2].Has("err") {
		t.Errorf("log:\n%s", e.log.Text())
	}
}

// A Jira that asks for a pause gets it: no more requests in this pass, and none
// before the time it named is over.
func TestTrackerRetryAfter(t *testing.T) {
	e, j := tracked(t)
	e.two(t, j)
	j.busy, j.after = true, "3600"
	e.wantPass(t, j, "too many requests", 15*time.Minute, 0, 0, "PEN-1")
	e.kept(t, "too many requests")
	l := e.log.With("tracker: a status was not read")
	if len(l) != 1 || l[0].Str("code") != "429" || l[0].Has("err") {
		t.Errorf("log:\n%s", e.log.Text())
	}
	j.busy = false
	e.wantPass(t, j, "in the pause", 45*time.Minute, 0, 0, "")
	e.wantPass(t, j, "its last minute", 74*time.Minute, 0, 0, "")
	e.wantPass(t, j, "after it", 76*time.Minute, 2, 0, "PEN-1 PEN-2")
	// without a time: the next pass
	j.busy, j.after = true, ""
	e.wantPass(t, j, "too many again", 91*time.Minute, 0, 0, "PEN-1")
	j.busy = false
	e.wantPass(t, j, "the next pass", 106*time.Minute, 2, 0, "PEN-1 PEN-2")
}

// A pass has a limit; what it leaves is first in the next one.
func TestTrackerMostPerPass(t *testing.T) {
	e, j := tracked(t)
	e.three(t, j)
	e.srv.track.most = 2
	e.wantPass(t, j, "first", 0, 2, 2, "PEN-1 PEN-2")
	e.wantPass(t, j, "the rest first", 15*time.Minute, 2, 1, "PEN-3 PEN-1")
	e.wantPass(t, j, "and on", 30*time.Minute, 2, 0, "PEN-2 PEN-1")
}

// An issue of another address or project, of a destination that is gone, of a
// finding or an engagement that is gone, and a Confluence page are not read.
func TestTrackerSkipsRetargeted(t *testing.T) {
	e, j := tracked(t)
	d := e.srv.Store.DB()
	rm := e.sentIssue(t, "acme", "F-001", "PEN-1")
	put := func(o func(*db.ExportRemote)) {
		t.Helper()
		r := rm
		o(&r)
		if err := d.SetExportRemote(r); err != nil {
			t.Fatal(err)
		}
	}
	put(func(r *db.ExportRemote) { r.Target = "https://other PEN" })
	put(func(r *db.ExportRemote) { r.Destination = "old" })
	put(func(r *db.ExportRemote) { r.Destination = "docx" })
	put(func(r *db.ExportRemote) { r.Finding = "F-009" })
	put(func(r *db.ExportRemote) { r.Eng = "gone" })
	put(func(r *db.ExportRemote) { r.Destination, r.RemoteID = "confluence", "12345" })
	e.wantPass(t, j, "none of them", 0, 0, 0, "")
	put(func(r *db.ExportRemote) { r.RemoteID = "12345" }) // no issue key
	e.wantPass(t, j, "no key", 0, 0, 0, "")
	put(func(*db.ExportRemote) {})
	j.statuses["PEN-1"] = [2]string{"To Do", "new"}
	e.wantPass(t, j, "back at the target", 0, 1, 1, "PEN-1")
	if len(e.log.With("tracker: a status was not read")) != 0 {
		t.Errorf("log:\n%s", e.log.Text())
	}
}

// Two destinations of one Jira share its pause, and one of another host goes on.
func TestTrackerHostsApart(t *testing.T) {
	e, j := tracked(t)
	e.two(t, j)
	firm := e.jira(t, false) // jira.yaml is the other Jira's now
	firm.statuses = map[string][2]string{"PEN-1": {"To Do", "new"}}
	b, err := os.ReadFile(filepath.Join(e.srv.Export.Dir, "jira.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(b), firm.host(), j.host(), 1)
	for _, name := range []string{"a1", "a2"} { // before jira in the order of a pass
		if err := os.WriteFile(filepath.Join(e.srv.Export.Dir, name+".yaml"), []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
		rm := db.ExportRemote{Destination: name, Eng: "acme", Finding: "F-001", Target: e.target(t, name), RemoteID: "PEN-1"}
		if err := e.srv.Store.DB().SetExportRemote(rm); err != nil {
			t.Fatal(err)
		}
	}
	e.sentIssue(t, "acme", "F-001", "PEN-1") // at the new one
	j.busy, j.after = true, "30"
	e.wantPass(t, j, "one Jira is busy", 15*time.Minute, 1, 1, "PEN-1")
	if !slices.Equal(firm.reads, []string{srvLogin + " PEN-1"}) {
		t.Errorf("the other Jira was asked %v", firm.reads)
	}
}

// A changed status tells the open finding page alone: no list and no badge
// reads again. An unchanged one tells nobody.
func TestTrackerChangeRefreshes(t *testing.T) {
	e, j := tracked(t)
	e.sentIssue(t, "acme", "F-001", "PEN-1")
	sub := e.srv.Events.Subscribe("acme", "F-001", 16)
	defer e.srv.Events.Unsubscribe(sub)
	j.statuses["PEN-1"] = [2]string{"To Do", "new"}
	for i, c := range []struct {
		status [2]string
		want   string
	}{{[2]string{"To Do", "new"}, "tracker"}, {[2]string{"To Do", "new"}, ""}, {[2]string{"In Progress", "indeterminate"}, "tracker"}, {[2]string{"In Progress", "new"}, "tracker"}} {
		j.statuses["PEN-1"] = c.status
		e.pass(t, j, time.Duration(i)*15*time.Minute)
		if got := kinds(sub); got != c.want {
			t.Errorf("pass %d, %v: events %q, want %q", i, c.status, got, c.want)
		}
	}
}

// Whatever Jira says, the finding's status is YARS's own, and no account has
// done anything.
func TestTrackerNeverChangesWorkflow(t *testing.T) {
	e, j := tracked(t)
	e.toComplete(t)
	e.sentIssue(t, "acme", "F-001", "PEN-1")
	j.statuses["PEN-1"] = [2]string{"Done", "done"}
	form := func() string {
		return between(e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String(), `id="pick-F-001-sql-injection"`, ">")
	}
	before, commit := form(), e.lastCommit(t)
	audits := func() int {
		_, n, err := e.srv.Store.DB().AuditQuery(db.AuditFilter{Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	was := audits()
	e.wantPass(t, j, "done", 0, 1, 1, "PEN-1")
	if e.status(t) != "complete" || form() != before || !strings.Contains(before, "checked") || e.lastCommit(t) != commit || audits() != was {
		t.Errorf("status %s, tick %q, commit %s, %d audit lines (%d before)", e.status(t), form(), e.lastCommit(t), audits(), was)
	}
}

// The issue of a finding that moved stays with its old number and is read no
// more; one of a merged or withdrawn finding is read as before, since its page
// still shows it; with the engagement the rows go, also for a read under way.
func TestTrackerMovedMergedDeleted(t *testing.T) {
	e, j := tracked(t)
	other, err := e.srv.Store.CreateFinding("acme", "Missing HSTS", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	e.sentIssue(t, "acme", "F-001", "PEN-1")
	e.sentIssue(t, "acme", "F-002", "PEN-2")
	j.statuses["PEN-1"], j.statuses["PEN-2"] = [2]string{"To Do", "new"}, [2]string{"To Do", "new"}
	if err := e.srv.Store.Merge("acme", other.Dir, fdir, wDora); err != nil {
		t.Fatal(err)
	}
	e.wantPass(t, j, "F-002 merged into F-001", 0, 2, 2, "PEN-1 PEN-2")
	e.newEng(t, "beta", "alice")
	if _, err := e.srv.Store.MoveFinding("acme", fdir, "beta", false, wDora); err != nil {
		t.Fatal(err)
	}
	e.wantPass(t, j, "F-001 moved to beta", 15*time.Minute, 1, 0, "PEN-2")
	if rm := e.remote(t, "acme", "F-001"); rm.Status != "To Do" {
		t.Errorf("the old number's row: %+v", rm)
	}
	if l, err := e.srv.Store.DB().Trackers("beta", "F-001"); err != nil || len(l) != 0 {
		t.Errorf("the moved finding has the old issue: %+v %v", l, err)
	}
	// the engagement is deleted while its issue is read
	j.statuses["PEN-2"] = [2]string{"Done", "done"}
	j.onRead = func(*http.Request) { e.deleteEng(t, "acme") }
	e.wantPass(t, j, "deleted meanwhile", 30*time.Minute, 1, 0, "PEN-2")
	if l, err := e.srv.Store.DB().AllExportRemotes(); err != nil || len(l) != 0 {
		t.Errorf("rows of a deleted engagement: %+v %v", l, err)
	}
	j.onRead = nil
	e.wantPass(t, j, "deleted", 45*time.Minute, 0, 0, "")
}

// The worker starts once, reads by itself, and ends with the server also while
// a read waits: that read is neither stored nor logged.
func TestTrackerStopsWithTheServer(t *testing.T) {
	lg, logged := logs.NewRecorder()
	e := newEnvLog(t, lg)
	e.exporters(t, fakePandoc)
	j := e.jira(t, false)
	j.statuses = map[string][2]string{"PEN-1": {"In Progress", "indeterminate"}}
	e.sentIssue(t, "acme", "F-001", "PEN-1")
	asked := make(chan struct{}, 10)
	j.onRead = func(r *http.Request) {
		asked <- struct{}{}
		<-r.Context().Done()
	}
	e.srv.track.every = 10 * time.Millisecond
	e.srv.startTracker()
	done := e.srv.track.done
	e.srv.startTracker()
	if done == nil || e.srv.track.done != done {
		t.Fatal("started twice, or not at all")
	}
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("no pass")
	}
	closed := make(chan struct{})
	go func() { e.srv.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(4 * time.Second): // before the export's own limit
		t.Fatal("Close waits for the read")
	}
	if rm := e.remote(t, "acme", "F-001"); rm.StatusRead != "" || rm.StatusTried != "" {
		t.Errorf("stored %+v", rm)
	}
	if strings.Contains(logged.Text(), "tracker:") {
		t.Errorf("log:\n%s", logged.Text())
	}
}

// put stores a row of acme's finding id: the issue key with a status (cat "":
// never read).
func (e *env) put(t *testing.T, dest, id, key, status, cat string) {
	t.Helper()
	d := e.srv.Store.DB()
	rm := db.ExportRemote{Destination: dest, Eng: "acme", Finding: id, Target: "https://jira.example PEN", RemoteID: key, URL: "https://jira.example/browse/" + key}
	if err := d.SetExportRemote(rm); err != nil {
		t.Fatal(err)
	}
	if cat == "" {
		return
	}
	rm.Status, rm.StatusCat, rm.StatusRead = status, cat, "2026-12-24T10:00:00Z"
	if ok, err := d.SetExportStatus(rm); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

const emptyTrack = `<span class="trackslot"></span>`

// trackSlot is the one slot for a Jira issue in b's head, or in b, a part of a
// page without a head.
func trackSlot(t *testing.T, b string) string {
	t.Helper()
	if n := strings.Count(b, `class="trackslot"`); n != 1 {
		t.Fatalf("%d slots:\n%s", n, b)
	}
	_, rest, _ := strings.Cut(b, `<span class="trackslot">`)
	in, _, ok := strings.Cut(rest, `<span class="rtslot">`)
	if !ok {
		in, _, _ = strings.Cut(rest, "</td>")
	}
	return `<span class="trackslot">` + in
}

// tracks is the slot with the issue key and, unless class is "none", its status.
func tracks(key, class, status string) string {
	out := `<span class="trackslot"><a class="idchip tkey" href="https://jira.example/browse/` + key + `" title="` + key + `">` + key + `</a>`
	if class != "none" {
		out += `<span class="tag` + class + `" title="` + status + `">` + status + `</span>`
	}
	return out + "</span>"
}

// The head has one slot of fixed width for the issue, empty without one, also
// while the title is edited.
func TestTrackSlotFixed(t *testing.T) {
	e := setup(t)
	pages := func(what, want string) {
		t.Helper()
		for _, p := range []string{fshort, fshort + "/head", fshort + "/title/edit"} {
			if got := trackSlot(t, e.do(t, "alice", "GET", p, nil, hxReq).Body.String()); got != want {
				t.Errorf("%s, %s:\n%s, want\n%s", what, p, got, want)
			}
		}
	}
	pages("not sent", emptyTrack)
	e.put(t, "wiki", "F-001", "12345", "", "")
	pages("a Confluence page", emptyTrack)
	e.put(t, "jira", "F-001", "PEN-1", "", "")
	pages("never read", tracks("PEN-1", "none", ""))
	e.put(t, "jira", "F-001", "PEN-1", "To Do", "new")
	pages("read", tracks("PEN-1", "", "To Do"))
	noInline(t, "the page", e.do(t, "alice", "GET", fshort, nil, nil).Body.String())
	css := styleSheet(t)
	css.want(t, ".trackslot", "width: 208px", "height: 22px", "flex: none", "display: inline-flex", "align-items: center", "gap: 8px")
	css.want(t, ".trackslot .tkey", "max-width: 80px", "display: inline-block", "line-height: 20px", "font-weight: 500", "white-space: nowrap", "overflow: hidden", "text-overflow: ellipsis")
	css.want(t, ".trackslot .tag", "height: 22px", "display: block", "line-height: 20px", "text-align: center")
}

// The colours of the categories; one that is not known has none and is no error.
func TestTrackSlotTags(t *testing.T) {
	e := setup(t)
	for _, c := range []struct{ status, cat, class, shown string }{
		{"To Do", "new", "", "To Do"},
		{"In Progress", "indeterminate", " warn", "In Progress"},
		{"Done", "done", " status-ok", "Done"},
		{"Done", "unknown", "", "Done"},
		{"Done", "something of tomorrow", "", "Done"},
		{"", "notfound", " bad", "not found"},
		{`<b>x`, "new", "", "&lt;b&gt;x"},
	} {
		e.put(t, "jira", "F-001", "PEN-1", c.status, c.cat)
		if got, want := trackSlot(t, e.do(t, "alice", "GET", fshort, nil, nil).Body.String()), tracks("PEN-1", c.class, c.shown); got != want {
			t.Errorf("%s %q:\n%s, want\n%s", c.cat, c.status, got, want)
		}
	}
	// of two destinations, the one sent to last
	e.put(t, "jira2", "F-001", "OPS-7", "Done", "done")
	if _, err := e.srv.Store.DB().Exec("UPDATE export_remote SET updated = '2026-01-01T00:00:00Z' WHERE destination = 'jira'"); err != nil {
		t.Fatal(err)
	}
	if got, want := trackSlot(t, e.do(t, "alice", "GET", fshort, nil, nil).Body.String()), tracks("OPS-7", " status-ok", "Done"); got != want {
		t.Errorf("two issues:\n%s, want\n%s", got, want)
	}
}

// The open head reads again when the tracker says so, and is sent only when
// what it shows of the issue is different. No other part of the page listens.
func TestHeadLiveSeesTracker(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", fshort, nil, nil).Body.String()
	head := openTag(t, b, "fhead")
	if !strings.Contains(head, "sse:tracker") || strings.Count(b, "sse:tracker") != 1 {
		t.Fatalf("who listens to the tracker: %d, the head %s", strings.Count(b, "sse:tracker"), head)
	}
	live := func(b string) string {
		_, u, _ := strings.Cut(openTag(t, b, "fhead"), `hx-get="`)
		u, _, _ = strings.Cut(u, `"`)
		return strings.ReplaceAll(u, "&amp;", "&")
	}
	url := live(b)
	want := func(what string, code int, slot string) {
		t.Helper()
		rec := e.do(t, "alice", "GET", url, nil, hxReq)
		if rec.Code != code {
			t.Fatalf("%s: %d, want %d", what, rec.Code, code)
		}
		if code == 200 {
			if got := trackSlot(t, rec.Body.String()); got != slot {
				t.Errorf("%s:\n%s", what, got)
			}
			url = live(rec.Body.String())
		}
	}
	want("not sent", 204, "")
	e.put(t, "wiki", "F-001", "12345", "", "")
	want("a Confluence page", 204, "")
	e.put(t, "jira", "F-001", "PEN-1", "To Do", "new")
	want("sent", 200, tracks("PEN-1", "", "To Do"))
	want("nothing new", 204, "")
	e.put(t, "jira", "F-001", "PEN-1", "In Progress", "indeterminate")
	want("another status", 200, tracks("PEN-1", " warn", "In Progress"))
	want("nothing new again", 204, "")
}

// In the simple workflow everyone sees the issue as well.
func TestTrackSlotSimple(t *testing.T) {
	e := setupSimple(t)
	e.put(t, "jira", "F-001", "PEN-1", "Done", "done")
	if got, want := trackSlot(t, e.do(t, "ben", "GET", fshort, nil, nil).Body.String()), tracks("PEN-1", " status-ok", "Done"); got != want {
		t.Errorf("%s, want\n%s", got, want)
	}
}

// New retest shows the issue of each finding and its status, and ticks the same
// findings as without: the director decides what is retested.
func TestRetestTrackerColumn(t *testing.T) {
	for _, c := range []struct {
		user string
		mk   func(*testing.T) *env
	}{{"dora", setup}, {"anna", setupSimple}} {
		e := c.mk(t)
		page := func() string { return e.do(t, c.user, "GET", "/e/acme/retest/new", nil, nil).Body.String() }
		if b := page(); !strings.Contains(b, `<tr class="emptyrow"><td colspan="6">—</td></tr>`) {
			t.Errorf("%s: the empty table:\n%s", c.user, between(b, "<tbody>", "</tbody>"))
		}
		if _, err := e.srv.Store.CreateFinding("acme", "Missing HSTS", e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
		e.setStatus(t, "acme", "F-001", "complete")
		e.setStatus(t, "acme", "F-002", "reported")
		before := page()
		e.put(t, "jira", "F-001", "PEN-1", "Done", "done")
		b := page()
		if !strings.Contains(b, `<th class="c-trk">Tracker</th></tr>`) {
			t.Errorf("%s: no column", c.user)
		}
		row := func(id string) string {
			_, rest, _ := strings.Cut(b, `id="pick-`+id)
			return between(rest, "<td", "</tr>")
		}
		if got, want := trackSlot(t, row("F-001")), tracks("PEN-1", " status-ok", "Done"); got != want {
			t.Errorf("%s: F-001 has %s, want\n%s", c.user, got, want)
		}
		if got := trackSlot(t, row("F-002")); got != `<span class="trackslot">—</span>` {
			t.Errorf("%s: F-002 has %s", c.user, got)
		}
		if n := strings.Count(b, " checked"); n != 2 || n != strings.Count(before, " checked") {
			t.Errorf("%s: %d ticked", c.user, n)
		}
		noInline(t, "New retest", b)
	}
	styleSheet(t).want(t, ".table th.c-trk", "width: 248px")
}

// Without exporting there is no worker.
func TestTrackerNotStarted(t *testing.T) {
	e := setup(t)
	if e.srv.startTracker(); e.srv.track.done != nil {
		t.Error("started without exporting")
	}
}
