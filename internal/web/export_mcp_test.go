package web

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/mcp"
	"github.com/abno525/yars/internal/store"
)

// mcpStart starts an export over MCP and returns its job.
func (e *env) mcpStart(t *testing.T, u config.User, dest string, dirs ...string) string {
	t.Helper()
	id, err := e.srv.MCPExports().Start(u, "acme", dest, dirs)
	if err != nil || id == "" {
		t.Fatalf("%s's export to %s: %q %v", u.Username, dest, id, err)
	}
	return id
}

// mcpEnded waits for job of u and returns it as MCP tells it.
func (e *env) mcpEnded(t *testing.T, u config.User, job string) mcp.ExportJob {
	t.Helper()
	var j mcp.ExportJob
	waitUntil(t, "the job to end", func() bool {
		var ok bool
		if j, ok = e.srv.MCPExports().Job(u, "acme", job); !ok {
			t.Fatalf("%s's job %s is not there", u.Username, job)
		}
		return j.State == jobReady || j.State == jobFailed
	})
	return j
}

// tokenOf is u calling through a new MCP token of theirs.
func (e *env) tokenOf(t *testing.T, u config.User) config.User {
	t.Helper()
	_, info, err := e.srv.Tokens.Create(u.Username, u.Username, db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	u.Token = info.ID
	return u
}

// A download over MCP is a job of the account: the answer names the file, the
// account's Export page has it for its download, and nobody else sees either.
// The Full export is the website's alone.
func TestMCPExportDownloadIsAJob(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	ex := e.srv.MCPExports()
	for i, c := range []struct{ dl, file string }{{"pdf", "acme.pdf"}, {"docx", "acme.docx"}, {"zip", "acme-html.zip"}, {"sarif", "acme.sarif"}} {
		id := e.mcpStart(t, wAlice, "download:"+c.dl, fdir, fdir)
		j := e.mcpEnded(t, wAlice, id)
		if j.ID != id || j.State != jobReady || j.File != c.file || j.Size == 0 || j.Reason != "" || j.Sent != nil {
			t.Fatalf("%s: %+v", c.dl, j)
		}
		if newest, ok := ex.Job(wAlice, "acme", ""); !ok || newest.ID != id {
			t.Errorf("%s: the newest job is %+v", c.dl, newest)
		}
		if _, ok := ex.Job(wBob, "acme", id); ok {
			t.Errorf("%s: bob sees alice's job", c.dl)
		}
		file := jobDownload(t, e.jobSlot(t, "alice"))
		if file != "/e/acme/export/download/"+id {
			t.Errorf("%s: the page's slot has %s", c.dl, file)
		}
		if rec := e.do(t, "alice", "GET", file, nil, nil); rec.Code != 200 || int64(rec.Body.Len()) != j.Size {
			t.Errorf("%s: the download: %d, %d bytes of %d", c.dl, rec.Code, rec.Body.Len(), j.Size)
		}
		if rec := e.do(t, "bob", "GET", file, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: bob's download: %d", c.dl, rec.Code)
		}
		h, _ := e.srv.Store.DB().Exports("acme", 10)
		if len(h) != i+1 || h[0].Destination != "download:"+c.dl || !h[0].OK || h[0].By != "alice" || len(itemsOf(h[0])) != 1 {
			t.Errorf("%s: history %+v", c.dl, h)
		}
	}
	if _, ok := ex.Job(wBob, "acme", ""); ok {
		t.Error("bob has a job")
	}
	for _, dest := range []string{"download:full", "download:", "pdf", ""} {
		if _, err := ex.Start(wAlice, "acme", dest, []string{fdir}); err != mcp.Refuse("invalid", "unknown destination "+strconv.Quote(dest)) {
			t.Errorf("%q: %v", dest, err)
		}
	}
}

// The file of an export is also at the address get_export names: for a token of
// the account that made it, as the Export page sends it, and for as long.
func TestMCPExportFile(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	m := &mcp.Server{Store: e.srv.Store, Index: e.srv.Index, Cfg: e.srv.Cfg, Exports: e.srv.MCPExports()}
	e.srv.MCP, e.srv.MCPFile = m.HTTPHandler(e.srv.Tokens), m.FileHandler(e.srv.Tokens)
	e.h = e.srv.Handler()
	bearer := func(user string) map[string]string {
		t.Helper()
		tok, _, err := e.srv.Tokens.Create(user, user, db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{"export"}})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"Authorization": "Bearer " + tok}
	}
	alice, bob := bearer("alice"), bearer("bob")
	job := e.mcpStart(t, wAlice, "download:pdf", fdir)
	e.mcpEnded(t, wAlice, job)
	path := "/mcp/export/acme/" + job
	page := e.do(t, "alice", "GET", "/e/acme/export/download/"+job, nil, nil)
	rec := e.do(t, "", "GET", path, nil, alice)
	if rec.Code != http.StatusOK || rec.Body.Len() == 0 || rec.Body.String() != page.Body.String() {
		t.Fatalf("the file: %d, %d bytes, the page's has %d", rec.Code, rec.Body.Len(), page.Body.Len())
	}
	for _, h := range []string{"Content-Type", "Content-Disposition", "Cache-Control", "X-Content-Type-Options", "Content-Security-Policy"} {
		if got, want := rec.Header().Get(h), page.Header().Get(h); got == "" || got != want {
			t.Errorf("%s: %q, the page sends %q", h, got, want)
		}
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Error("the answer sets a cookie")
	}
	for what, r := range map[string]struct {
		user string
		hdr  map[string]string
		code int
	}{
		"a colleague's token":              {"", bob, http.StatusNotFound},
		"a session without a token":        {"alice", nil, http.StatusUnauthorized},
		"a session with a colleague's one": {"alice", bob, http.StatusNotFound},
	} {
		if rec := e.do(t, r.user, "GET", path, nil, r.hdr); rec.Code != r.code {
			t.Errorf("%s: %d, want %d", what, rec.Code, r.code)
		}
	}
	// a mistake in the address or the method is an error, not the login's
	// redirect, which a download would keep as the report
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{"GET", path + "/", http.StatusNotFound},
		{"GET", "/mcp/export/acme", http.StatusNotFound},
		{"GET", "/mcp/export/", http.StatusNotFound},
		{"POST", path, http.StatusMethodNotAllowed},
		{"DELETE", path, http.StatusMethodNotAllowed},
	} {
		if rec := e.do(t, "", c.method, c.path, nil, alice); rec.Code != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, rec.Code, c.code)
		}
	}
	e.srv.exports.now = func() time.Time { return time.Now().Add(exportKeep + time.Minute) }
	if rec := e.do(t, "", "GET", path, nil, alice); rec.Code != http.StatusNotFound {
		t.Errorf("after its time: %d", rec.Code)
	}
}

// What an export can go to: the downloads first, then the destinations; one
// that takes nothing now says so, and Start refuses it.
func TestMCPExportDestinations(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	ex := e.srv.MCPExports()
	ids := func(off bool) string {
		t.Helper()
		ds, err := ex.Destinations(wAlice, "acme")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, d := range ds {
			if d.Off == off {
				out = append(out, d.ID)
			}
		}
		return strings.Join(out, " ")
	}
	notSet := mcp.Refuse("not_allowed", "exporting is not set up on this server")
	const data = " download:csv download:json download:sarif"
	if on, off := ids(false), ids(true); on != "download:zip" || off != "download:pdf download:docx"+data {
		t.Errorf("without exports: on %s, off %s", on, off)
	}
	for _, dest := range []string{"download:pdf", "download:csv"} {
		if _, err := ex.Start(wAlice, "acme", dest, []string{fdir}); err != notSet {
			t.Errorf("%s without exports: %v", dest, err)
		}
	}
	e.exporters(t, fakePandoc)
	e.jira(t, true)
	if on, off := ids(false), ids(true); on != "download:pdf download:docx download:zip"+data+" confluence docx jira" || off != "" {
		t.Errorf("on %s, off %s", on, off)
	}
	ds, _ := ex.Destinations(wAlice, "acme")
	if d := ds[0]; d.Name != "PDF report" || d.Kind != mcp.KindDownload || d.Marks || d.Statuses != nil {
		t.Errorf("the PDF: %+v", d)
	}
	if d := ds[8]; d.Name != "Jira" || d.Kind != mcp.KindSend || !d.Marks || !slices.Equal(d.Statuses, []string{"complete"}) {
		t.Errorf("Jira: %+v", d)
	}
	pandoc := e.srv.Export.PandocPath
	e.srv.Export.PandocPath = ""
	if on, off := ids(false), ids(true); on != "download:zip"+data+" confluence jira" || off != "download:pdf download:docx docx" {
		t.Errorf("without pandoc: on %s, off %s", on, off)
	}
	for _, dest := range []string{"download:docx", "docx"} {
		if _, err := ex.Start(wDora, "acme", dest, []string{fdir}); err != notSet {
			t.Errorf("%s without pandoc: %v", dest, err)
		}
	}
	e.srv.Export.PandocPath = pandoc
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if on, off := ids(false), ids(true); on != "download:pdf download:docx download:zip"+data || off != "confluence docx jira" {
		t.Errorf("archived: on %s, off %s", on, off)
	}
	if _, err := ex.Start(wDora, "acme", "jira", []string{fdir}); !errors.Is(err, store.ErrArchived) {
		t.Errorf("a send of an archived engagement: %v", err)
	}
	e.mcpEnded(t, wAlice, e.mcpStart(t, wAlice, "download:docx", fdir))
	if _, err := ex.Destinations(wDora, "nosuch"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an unknown engagement: %v", err)
	}
}

// The website and MCP share the account's one job, the server's cap and its
// stop.
func TestMCPExportOnePerAccount(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	refused := func(what string, u config.User, words string) {
		t.Helper()
		if _, err := e.srv.MCPExports().Start(u, "acme", "download:zip", []string{fdir}); err != mcp.Refuse("busy", words) {
			t.Errorf("%s: %v", what, err)
		}
	}
	e.pressPDF(t, "alice")
	refused("beside a press", wAlice, "an export of yours is still being made")
	job := e.mcpStart(t, wBob, "download:docx", fdir)
	rec := e.do(t, "bob", "POST", "/e/acme/export", url.Values{"download": {"pdf"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "an export of yours is still being made") {
		t.Errorf("a press beside an MCP export: %d", rec.Code)
	}
	e.srv.exports.jobsMax = 2
	refused("over the cap", wDora, "too many exports are being made; try again later")
	e.openGate(t)
	e.jobEnded(t, "alice")
	e.mcpEnded(t, wBob, job)
	e.srv.Close()
	refused("after the stop", wAlice, "the server is stopping")
}

// A job over MCP goes on only while the token that started it may: one revoked,
// one whose account must set a new password and one whose account is disabled or
// off the team end it when it leaves the queue. What it writes has the token's
// number.
func TestExportJobChecksTheAccountAgain(t *testing.T) {
	const noToken, noTeam = "the token no longer works", "your account no longer opens this engagement"
	for what, c := range map[string]struct {
		dest string
		lose func(*env, config.User) error
		why  string
	}{
		"revoked": {"download:zip", func(e *env, u config.User) error { return e.srv.Tokens.RevokeID("dora", u.Token, "", "") }, noToken},
		"expired": {"docx", func(e *env, u config.User) error {
			_, err := e.srv.Store.DB().Exec("UPDATE tokens SET expires = '2026-01-01T00:00:00Z'")
			return err
		}, noToken},
		"a new password due": {"docx", func(e *env, u config.User) error {
			_, err := e.srv.Store.DB().Exec("UPDATE users SET must_change = 1 WHERE username = 'alice'")
			return err
		}, noToken},
		"disabled":     {"download:docx", func(e *env, u config.User) error { return e.srv.Store.DB().SetDisabled("alice", true) }, noTeam},
		"off the team": {"download:zip", func(e *env, u config.User) error { return e.srv.Store.RemoveMember("acme", "alice", wDora) }, noTeam},
	} {
		t.Run(what, func(t *testing.T) {
			e := setupSerial(t)
			e.toComplete(t)
			e.exporters(t, fakePandoc)
			u := e.tokenOf(t, wAlice)
			free := e.busyWorkers(t)
			job := e.mcpStart(t, u, c.dest, fdir)
			time.Sleep(50 * time.Millisecond) // the job waits for a worker
			if err := c.lose(e, u); err != nil {
				t.Fatal(err)
			}
			free()
			if j := e.mcpEnded(t, u, job); j.State != jobFailed || j.Reason != c.why || j.Sent != nil {
				t.Errorf("the job: %+v", j)
			}
			if e.status(t) != "complete" || e.history(t) != 0 {
				t.Errorf("the finding is %s; %d history rows", e.status(t), e.history(t))
			}
		})
	}
	t.Run("the token's number", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, fakePandoc)
		var sent, status atomic.Int64
		e.srv.Store.OnEvent(func(ev store.Event) {
			switch ev.Kind {
			case store.EventExport:
				sent.Store(ev.Token)
			case store.EventStatus:
				status.Store(ev.Token)
			}
		})
		u := e.tokenOf(t, wAlice)
		j := e.mcpEnded(t, u, e.mcpStart(t, u, "docx", fdir))
		if j.State != jobReady || j.File != "acme.docx" || !slices.Equal(j.Sent, []mcp.SentFinding{{ID: "F-001", OK: true, Marked: true}}) {
			t.Errorf("the job: %+v", j)
		}
		if sent.Load() != u.Token || status.Load() != u.Token {
			t.Errorf("the token is %d; the send's event has %d, the finding's %d", u.Token, sent.Load(), status.Load())
		}
	})
}

// A send over MCP is refused as a press is, and checked again when its job
// leaves the queue: nothing reaches the service then.
func TestMCPExportSendChecksAgain(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t) // F-002 by bob
	draft, err := e.srv.Store.CreateFinding("acme", "Draft", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	e.exporters(t, fakePandoc)
	jira := e.jira(t, true)
	ex := e.srv.MCPExports()
	for what, c := range map[string]struct {
		u    config.User
		dest string
		dirs []string
		want error
	}{
		"a colleague's finding": {wAlice, "jira", []string{fdir, f2}, mcp.Refuse("not_allowed", "F-002: only the author, a director or a lead can send a finding")},
		"a draft":               {wAlice, "jira", []string{draft.Dir}, mcp.Refuse("invalid", "F-003 is draft")},
		"a draft's download":    {wAlice, "download:zip", []string{draft.Dir}, mcp.Refuse("invalid", "F-003 is draft")},
		"no finding":            {wAlice, "jira", nil, mcp.Refuse("invalid", "select at least one finding")},
	} {
		if _, err := ex.Start(c.u, "acme", c.dest, c.dirs); err != c.want {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, ok := ex.Job(wAlice, "acme", ""); ok {
		t.Error("a refused export left a job")
	}
	free := e.busyWorkers(t)
	job := e.mcpStart(t, wDora, "jira", fdir, f2)
	time.Sleep(50 * time.Millisecond)
	if err := withdrawOther(e.srv.Store, f2, "dup", wDora); err != nil {
		t.Fatal(err)
	}
	free()
	if j := e.mcpEnded(t, wDora, job); j.State != jobFailed || j.Reason != "F-002 is withdrawn" || j.Sent != nil {
		t.Errorf("the job: %+v", j)
	}
	if len(jira.writes) != 0 || e.status(t) != "complete" || e.history(t) != 0 {
		t.Errorf("jira got %v; F-001 is %s; %d history rows", jira.writes, e.status(t), e.history(t))
	}
}

// A send to a service makes no file. The job tells of each finding, and the
// Export page's slot leads to the send's result; one where no finding arrived
// is failed.
func TestMCPExportServiceSend(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	jira := e.jira(t, true)
	svc := "jira@" + strings.TrimPrefix(strings.Replace(jira.srv.URL, "127.0.0.1", "localhost", 1), "http://")
	if rec := e.do(t, "alice", "POST", "/settings/connections", url.Values{"service": {svc}, "key": {"alice@acme:ownkey"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("alice's key: %d", rec.Code)
	}
	jira.reject = "alice@acme:ownkey"

	id := e.mcpStart(t, wDora, "jira", fdir, f2)
	j := e.mcpEnded(t, wDora, id)
	if j.State != jobReady || j.File != "" || j.Size != 0 || j.Reason != "" || len(j.Sent) != 2 {
		t.Fatalf("the job: %+v", j)
	}
	if s := j.Sent[0]; s.ID != "F-001" || s.OK || s.Marked || s.URL != "" || !strings.Contains(s.Error, "key expired") {
		t.Errorf("F-001: %+v", s)
	}
	if s := j.Sent[1]; s.ID != "F-002" || !s.OK || !s.Marked || !strings.HasSuffix(s.URL, "/browse/PEN-1") || s.Error != "" {
		t.Errorf("F-002: %+v", s)
	}
	if e.statusOf(t, "acme", fdir) != "complete" || e.statusOf(t, "acme", f2) != "reported" {
		t.Errorf("F-001 is %s, F-002 %s", e.statusOf(t, "acme", fdir), e.statusOf(t, "acme", f2))
	}
	slot := e.jobSlot(t, "dora")
	const result = `<a class="btn secondary sm w128" href="/e/acme/export?sent=1">Result</a>`
	if !strings.Contains(slot, `<span class="tag status-ok">ready</span>`) || !strings.Contains(slot, ">1 of 2 sent</span>") || !strings.Contains(slot, result) || strings.Contains(slot, "/export/download/") || jobPoll(slot) != "" {
		t.Errorf("the slot:\n%s", slot)
	}
	if b := e.do(t, "dora", "GET", "/e/acme/export?sent=1", nil, nil).Body.String(); !strings.Contains(b, "res-partial") {
		t.Error("the result page shows no partial send")
	}
	if rec := e.do(t, "dora", "GET", "/e/acme/export/download/"+id, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a download of a send: %d", rec.Code)
	}
	if _, rows := historyRows(t, e.onExport(t, "dora")); len(rows) != 1 || rowFile(rows[0]) != "" {
		t.Errorf("the History: %v", rows)
	}

	j = e.mcpEnded(t, wAlice, e.mcpStart(t, wAlice, "jira", fdir))
	if j.State != jobFailed || j.Reason != "" || len(j.Sent) != 1 || j.Sent[0].OK {
		t.Errorf("a send where nothing arrived: %+v", j)
	}
	if slot := e.jobSlot(t, "alice"); !strings.Contains(slot, `<span class="tag bad">failed</span>`) || !strings.Contains(slot, ">0 of 1 sent</span>") || !strings.Contains(slot, `href="/e/acme/export?sent=2">Result</a>`) {
		t.Errorf("its slot:\n%s", slot)
	}
	if recs := e.log.With("export job ended"); len(recs) != 2 || recs[0].Str("outcome") != "ready" || recs[1].Str("outcome") != "failed" {
		t.Errorf("the jobs' log lines: %v", recs)
	}
}

// One send to a service runs at a time, whoever asked: the next is queued, and
// neither keeps a report waiting.
func TestMCPExportServiceSlot(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	jira := e.jira(t, true)
	ex := e.srv.MCPExports()
	jira.mu.Lock() // Jira does not answer
	held := true
	answer := func() {
		if held {
			held = false
			jira.mu.Unlock()
		}
	}
	defer answer()
	first := e.mcpStart(t, wDora, "jira", fdir)
	waitUntil(t, "the first send to run", func() bool {
		j, _ := ex.Job(wDora, "acme", first)
		return j.State == jobRunning
	})
	second := e.mcpStart(t, wBob, "jira", f2)
	if j := e.mcpEnded(t, wAlice, e.mcpStart(t, wAlice, "download:pdf", fdir)); j.State != jobReady {
		t.Errorf("a PDF beside the sends: %+v", j)
	}
	if j, _ := ex.Job(wBob, "acme", second); j.State != jobQueued {
		t.Errorf("the second send is %s", j.State)
	}
	answer()
	for u, id := range map[*config.User]string{&wDora: first, &wBob: second} {
		if j := e.mcpEnded(t, *u, id); j.State != jobReady || len(j.Sent) != 1 || !j.Sent[0].OK {
			t.Errorf("%s's send: %+v", u.Username, j)
		}
	}
}

// A destination is read again when a send to it leaves the queue: one that was
// deleted gets nothing, one that was changed is used as it is then.
func TestMCPExportDestinationChanged(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	jira := e.jira(t, true)
	file := filepath.Join(e.srv.Export.Dir, "jira.yaml")
	marks, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// send is dora's send of F-001 with the destination changed while it waits
	send := func(change func() error) mcp.ExportJob {
		t.Helper()
		free := e.busyWorkers(t)
		job := e.mcpStart(t, wDora, "jira", fdir)
		time.Sleep(50 * time.Millisecond) // the job waits for a worker
		err := change()
		free()
		if err != nil {
			t.Fatal(err)
		}
		return e.mcpEnded(t, wDora, job)
	}
	if j := send(func() error { return os.Remove(file) }); j.State != jobFailed || j.Reason != `unknown destination "jira"` || j.Sent != nil {
		t.Errorf("deleted: %+v", j)
	}
	if len(jira.writes) != 0 || e.status(t) != "complete" || e.history(t) != 0 {
		t.Errorf("deleted: jira got %v; F-001 is %s; %d history rows", jira.writes, e.status(t), e.history(t))
	}
	if err := os.WriteFile(file, marks, 0o644); err != nil {
		t.Fatal(err)
	}
	j := send(func() error { return os.WriteFile(file, append(marks, "mark_reported: false\n"...), 0o644) })
	if j.State != jobReady || len(j.Sent) != 1 || !j.Sent[0].OK || j.Sent[0].Marked || e.status(t) != "complete" {
		t.Errorf("it marks no more: %+v; F-001 is %s", j, e.status(t))
	}
}

// A service that does not answer holds the server's stop for a while only: the
// finding is recorded as not sent then.
func TestMCPExportStopIsBounded(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.srv.Export.Timeout = time.Minute
	e.srv.sendGrace = 100 * time.Millisecond
	jira := e.jira(t, true)
	jira.mu.Lock() // Jira does not answer
	defer jira.mu.Unlock()
	id := e.mcpStart(t, wDora, "jira", fdir)
	waitUntil(t, "the send to run", func() bool {
		j, _ := e.srv.MCPExports().Job(wDora, "acme", id)
		return j.State == jobRunning
	})
	began := time.Now()
	e.srv.Close()
	if took := time.Since(began); took > 20*time.Second {
		t.Errorf("the stop took %s", took)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 1 || h[0].OK || !itemsOf(h[0])[0].Retryable() || e.status(t) != "complete" {
		t.Errorf("history %+v; F-001 is %s", h, e.status(t))
	}
}

// stopsAt is an HTTP client that calls stop at a POST: before it goes out, or
// once it was answered.
type stopsAt struct {
	stop     func()
	answered bool
}

func (c stopsAt) Do(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" && !c.answered {
		c.stop()
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil || r.Method != "POST" || !c.answered {
		return resp, err
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	c.stop()
	return resp, err
}

// The server's stop ends a send between two findings, never in a finding's
// request: what arrived is marked and in the history, what did not says so and
// can be sent again.
func TestMCPExportStopped(t *testing.T) {
	for what, answered := range map[string]bool{"in a request": false, "after its answer": true} {
		t.Run(what, func(t *testing.T) {
			e := setupSerial(t)
			e.toComplete(t)
			f2 := e.secondComplete(t)
			e.exporters(t, fakePandoc)
			jira := e.jira(t, true)
			e.srv.Export.HTTP = stopsAt{e.srv.StopWorkers, answered}
			id := e.mcpStart(t, wDora, "jira", fdir, f2)
			j := e.mcpEnded(t, wDora, id)
			e.srv.Close()
			if j.State != jobReady || len(j.Sent) != 2 || !j.Sent[0].OK || !j.Sent[0].Marked || j.Sent[1].OK || j.Sent[1].Error != "not sent: the server stopped" {
				t.Errorf("the job: %+v", j)
			}
			if len(jira.writes) != 1 {
				t.Errorf("jira got %v", jira.writes)
			}
			if e.statusOf(t, "acme", fdir) != "reported" || e.statusOf(t, "acme", f2) != "complete" {
				t.Errorf("F-001 is %s, F-002 %s", e.statusOf(t, "acme", fdir), e.statusOf(t, "acme", f2))
			}
			h, _ := e.srv.Store.DB().Exports("acme", 10)
			if len(h) != 1 || h[0].OK {
				t.Fatalf("history %+v", h)
			}
			if items := itemsOf(h[0]); len(items) != 2 || items[0].Retryable() || !items[1].Retryable() {
				t.Errorf("the history's findings: %+v", items)
			}
		})
	}
}
