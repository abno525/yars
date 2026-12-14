package web

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/workflow"
)

// gatedPandoc is a fake pandoc that leaves the file "started" beside itself
// and then waits until the test makes the file "go" there.
const gatedPandoc = `#!/bin/sh
out=""
while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done
d=$(dirname "$0")
: > "$d/started"
while [ ! -e "$d/go" ]; do sleep 0.02; done
cat > "$out"
`

// pandocDir is the folder of the fake pandoc (its gate files).
func (e *env) pandocDir() string { return filepath.Dir(e.srv.Export.PandocPath) }

// openGate lets the gated pandoc finish.
func (e *env) openGate(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.pandocDir(), "go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

// waitUntil waits up to 10 s for cond, so a slow machine only makes a test
// slower.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("gave up waiting: %s", what)
		}
	}
}

// pandocStarted waits until the gated pandoc runs.
func (e *env) pandocStarted(t *testing.T) {
	t.Helper()
	waitUntil(t, "pandoc to start", func() bool {
		_, err := os.Stat(filepath.Join(e.pandocDir(), "started"))
		return err == nil
	})
}

var jobSlotRe = regexp.MustCompile(`(?s)<div class="jobslot" id="export-job".*?</div>`)

// jobSlot is the job slot of user's export page of acme.
func (e *env) jobSlot(t *testing.T, user string) string {
	t.Helper()
	slot := jobSlotRe.FindString(e.do(t, user, "GET", "/e/acme/export", nil, nil).Body.String())
	if slot == "" {
		t.Fatal("the export page has no job slot")
	}
	return slot
}

// jobEnded waits for user's job to be ready or failed and returns its slot.
func (e *env) jobEnded(t *testing.T, user string) string {
	t.Helper()
	var slot string
	waitUntil(t, "the job to end", func() bool {
		slot = e.jobSlot(t, user)
		return strings.Contains(slot, ">ready</span>") || strings.Contains(slot, ">failed</span>")
	})
	return slot
}

var (
	jobPollRe = regexp.MustCompile(`hx-get="(/e/acme/export/job/[0-9a-f]{32})" hx-trigger="every 2s"`)
	jobFileRe = regexp.MustCompile(`href="(/e/acme/export/download/[0-9a-f]{32})"`)
)

// jobPoll is the address a slot polls ("" when it does not).
func jobPoll(slot string) string {
	if m := jobPollRe.FindStringSubmatch(slot); m != nil {
		return m[1]
	}
	return ""
}

// jobDownload is a ready slot's download address.
func jobDownload(t *testing.T, slot string) string {
	t.Helper()
	m := jobFileRe.FindStringSubmatch(slot)
	if m == nil {
		t.Fatalf("no download in the slot:\n%s", slot)
	}
	return m[1]
}

// pressPDF presses the PDF card as user and wants the redirect to the page.
func (e *env) pressPDF(t *testing.T, user string) {
	t.Helper()
	rec := e.do(t, user, "POST", "/e/acme/export", url.Values{"download": {"pdf"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/export" {
		t.Fatalf("the PDF press: %d %q\n%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
}

// made presses the card id of kind ("dest" or "download") as user, for the
// finding F-001 or those in dirs, and returns the slot once its job ended.
func (e *env) made(t *testing.T, user, kind, id string, dirs ...string) string {
	t.Helper()
	if dirs == nil {
		dirs = []string{fdir}
	}
	rec := e.do(t, user, "POST", "/e/acme/export", url.Values{kind: {id}, "finding": dirs}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/export" {
		t.Fatalf("%s's press of %s: %d %q\n%s", user, id, rec.Code, rec.Header().Get("Location"), between(rec.Body.String(), `class="alertslot"`, "</div>"))
	}
	return e.jobEnded(t, user)
}

// A PDF press answers at once: the PDF is made in the background, and the
// press neither waits for pandoc nor ends with it. The page's slot shows the
// job and polls it while it runs; once ready it offers the file, and the
// history and audit rows are written once, at the end. Another account of
// the team sees no slot and gets no file, as for a token that does not exist.
func TestPDFPressAnswersAtOnce(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"pdf"}, "finding": {fdir}}, nil)
	}()
	select {
	case rec := <-done:
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("the PDF press answered %d, not a redirect to the page", rec.Code)
		}
	case <-time.After(10 * time.Second):
		e.openGate(t)
		<-done
		t.Fatal("the PDF press waited for pandoc")
	}
	slot := e.jobSlot(t, "alice")
	poll := jobPoll(slot)
	if poll == "" || !(strings.Contains(slot, ">queued</span>") || strings.Contains(slot, ">running</span>")) || !strings.Contains(slot, "PDF report") {
		t.Fatalf("the slot after the press:\n%s", slot)
	}
	e.pandocStarted(t)
	if b := e.do(t, "alice", "GET", poll, nil, nil).Body.String(); !strings.Contains(b, ">running</span>") || jobPoll(b) != poll {
		t.Fatalf("the polled slot while pandoc runs:\n%s", b)
	}
	if h, _ := e.srv.Store.DB().Exports("acme", 10); len(h) != 0 {
		t.Fatalf("history before the PDF is made: %+v", h)
	}
	e.openGate(t)
	var polled string
	waitUntil(t, "the polled slot to be ready", func() bool {
		polled = e.do(t, "alice", "GET", poll, nil, nil).Body.String()
		return strings.Contains(polled, ">ready</span>")
	})
	if jobPoll(polled) != "" || !strings.Contains(polled, "acme.pdf") {
		t.Fatalf("a ready slot polls on, or names no file:\n%s", polled)
	}
	file := jobDownload(t, polled)
	rec := e.do(t, "alice", "GET", file, nil, nil)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Disposition"), `filename="acme.pdf"`) || !strings.Contains(rec.Body.String(), `<div class="rp-cover">`) {
		t.Fatalf("the download: %d %v", rec.Code, rec.Header())
	}
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 1 || h[0].Destination != "download:pdf" || !h[0].OK || h[0].By != "alice" {
		t.Fatalf("history %+v", h)
	}
	if l, _ := e.srv.Store.DB().AuditLog(10); len(l) == 0 || l[0].Action != "export" || l[0].Detail != "pdf, 1 findings" || (len(l) > 1 && l[1].Action == "export") {
		t.Fatalf("audit %+v", l)
	}
	if e.status(t) != "complete" {
		t.Fatal("the PDF marked reported")
	}
	// bob is on the team: alice's job is not his
	tok := strings.TrimPrefix(file, "/e/acme/export/download/")
	unknownSlot := e.do(t, "bob", "GET", "/e/acme/export/job/"+strings.Repeat("0", 32), nil, nil)
	bobSlot := e.do(t, "bob", "GET", "/e/acme/export/job/"+tok, nil, nil)
	if bobSlot.Code != 200 || bobSlot.Body.String() != unknownSlot.Body.String() || strings.Contains(bobSlot.Body.String(), "acme.pdf") || jobPoll(bobSlot.Body.String()) != "" {
		t.Fatalf("bob's view of alice's job: %d\n%s", bobSlot.Code, bobSlot.Body.String())
	}
	unknownFile := e.do(t, "bob", "GET", "/e/acme/export/download/"+strings.Repeat("0", 32), nil, nil)
	bobFile := e.do(t, "bob", "GET", file, nil, nil)
	if bobFile.Code != http.StatusNotFound || bobFile.Body.String() != unknownFile.Body.String() {
		t.Fatalf("bob's download of alice's PDF: %d", bobFile.Code)
	}
	if slot := e.jobSlot(t, "bob"); strings.Contains(slot, "<span class=\"tag") || jobPoll(slot) != "" {
		t.Fatalf("bob's page shows alice's job:\n%s", slot)
	}
	// the log's line of the job: a fixed word, no file name
	recs := e.log.With("export job ended")
	if len(recs) != 1 || recs[0].Str("outcome") != "ready" || recs[0].Str("user") != "alice" || recs[0].Str("destination") != "download:pdf" || strings.Contains(e.log.Text(), "acme.pdf") {
		t.Fatalf("the job's log line: %v", recs)
	}
}

// moveClock moves ck, the server's export clock, on by d under the cache's
// lock, where the sweep worker reads it.
func (e *env) moveClock(ck *fakeClock, d time.Duration) {
	e.srv.exports.mu.Lock()
	defer e.srv.exports.mu.Unlock()
	ck.t = ck.t.Add(d)
}

// A job and its file are kept exportKeep after the job ends, then the slot
// is empty, the download is gone, and the sweep forgets them.
func TestPDFJobExpires(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	ck := &fakeClock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	e.srv.exports.now = ck.now
	e.pressPDF(t, "alice")
	file := jobDownload(t, e.jobEnded(t, "alice"))
	e.moveClock(ck, exportKeep-time.Second)
	if rec := e.do(t, "alice", "GET", file, nil, nil); rec.Code != 200 {
		t.Fatalf("the file before its time: %d", rec.Code)
	}
	e.moveClock(ck, 2*time.Second)
	if slot := e.jobSlot(t, "alice"); strings.Contains(slot, "<span class=\"tag") || strings.Contains(slot, "/export/download/") {
		t.Fatalf("an expired job's slot:\n%s", slot)
	}
	if rec := e.do(t, "alice", "GET", file, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("an expired file: %d", rec.Code)
	}
	e.srv.exports.sweep()
	if n := e.srv.exports.len(); n != 0 {
		t.Fatalf("%d entries after the sweep", n)
	}
}

// The sweep worker drops an ended job and its file once they expired, with
// no other export after them: a server whose team only makes PDFs does not
// keep them in memory until the next press.
func TestPDFJobSweptByTheTimer(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	ck := &fakeClock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	e.srv.exports.now, e.srv.exports.every = ck.now, 10*time.Millisecond
	e.pressPDF(t, "alice")
	e.jobEnded(t, "alice")
	if n := e.srv.exports.len(); n != 1 {
		t.Fatalf("%d entries before the file expired", n)
	}
	e.moveClock(ck, exportKeep+time.Second)
	waitUntil(t, "the sweep worker to drop the expired PDF", func() bool { return e.srv.exports.len() == 0 })
}

// A queued or running job never expires and is never dropped by the cap,
// however long it takes.
func TestPDFJobPendingStays(t *testing.T) {
	ck := &fakeClock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	c := &exportCache{now: ck.now, max: 100}
	tok, err := c.startJob("alice", "acme", "PDF report")
	if err != nil {
		t.Fatal(err)
	}
	ck.t = ck.t.Add(24 * time.Hour)
	c.sweep()
	c.put("alice", "acme", fileOf(500)) // over the cap: alice's others go
	if it, ok := c.job("alice", "acme", tok); !ok || it.state != jobQueued {
		t.Fatalf("a queued job was dropped: %+v", it)
	}
	c.finishJob(tok, fileOf(10), nil)
	if _, ok := c.get("alice", "acme", tok); !ok {
		t.Fatal("the job's file is not kept")
	}
}

// pandoc's words go to the account's slot and the history, never to the log.
func TestPDFJobFailure(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, "#!/bin/sh\necho 'xelatex: Missing $ inserted near Marker7f3q' >&2\nexit 1\n")
	e.pressPDF(t, "alice")
	slot := e.jobEnded(t, "alice")
	if !strings.Contains(slot, ">failed</span>") || !strings.Contains(slot, "Marker7f3q") || strings.Contains(slot, "/export/download/") || jobPoll(slot) != "" {
		t.Fatalf("the failed slot:\n%s", slot)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 1 || h[0].OK || h[0].Destination != "download:pdf" || !strings.Contains(h[0].Error, "Marker7f3q") {
		t.Fatalf("history %+v", h)
	}
	if recs := e.log.With("export job ended"); len(recs) != 1 || recs[0].Str("outcome") != "failed" {
		t.Fatalf("the job's log line: %v", recs)
	}
	if strings.Contains(e.log.Text(), "Marker7f3q") {
		t.Fatalf("pandoc's words reached the log:\n%s", e.log.Text())
	}
}

// A panic while a job makes its file ends that job as failed and frees its
// worker; the server goes on (before: the whole server stopped). The log
// has the panic and its stack at error level.
func TestPDFJobPanic(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, fakePandoc)
	tok, err := e.srv.exports.startJob("alice", "acme", "PDF report")
	if err != nil {
		t.Fatal(err)
	}
	e.srv.runJob(tok, "alice", "acme", jobWork{"PDF report", "download:pdf", true, func(context.Context) (export.Result, error) {
		panic("Marker9k2w: a bug in a report's code")
	}})
	slot := e.jobEnded(t, "alice")
	if !strings.Contains(slot, ">failed</span>") || !strings.Contains(slot, "internal error") {
		t.Fatalf("the slot of a job that panicked:\n%s", slot)
	}
	if n := len(e.srv.jobSlots); n != 0 {
		t.Fatalf("%d workers still held", n)
	}
	crashed := e.log.With("export job crashed")
	if len(crashed) != 1 || crashed[0].Level != slog.LevelError || !strings.Contains(crashed[0].Str("err"), "Marker9k2w") || !strings.Contains(crashed[0].Str("stack"), "export_job_test.go") {
		t.Fatalf("the crash's log line: %v", crashed)
	}
	if recs := e.log.With("export job ended"); len(recs) != 1 || recs[0].Str("outcome") != "failed" {
		t.Fatalf("the job's log line: %v", recs)
	}
	// the next press works
	e.toComplete(t)
	e.pressPDF(t, "alice")
	if slot := e.jobEnded(t, "alice"); !strings.Contains(slot, ">ready</span>") {
		t.Fatalf("a press after the panic:\n%s", slot)
	}
}

// One account has one job queued or running: a second press is refused with
// words until it ends. Another account presses on, up to the server's cap.
func TestPDFJobOnePerAccount(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	e.pressPDF(t, "alice")
	rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"pdf"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "a report of yours is still being made") {
		t.Fatalf("a second press: %d", rec.Code)
	}
	e.pressPDF(t, "bob")
	e.srv.exports.jobsMax = 2
	rec = e.do(t, "carol", "POST", "/e/acme/export", url.Values{"download": {"pdf"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "too many reports are being made") {
		t.Fatalf("a press over the server's cap: %d", rec.Code)
	}
	e.openGate(t)
	e.jobEnded(t, "alice")
	e.jobEnded(t, "bob")
	e.pressPDF(t, "alice") // hers ended: she may press again
	e.jobEnded(t, "alice")
}

// A job that waits for a worker reads its findings again when it leaves the
// queue: one that left complete meanwhile refuses the job, and nothing is
// made or recorded.
func TestPDFJobRechecksFindings(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	for range exportJobsAtOnce { // every worker busy
		e.srv.jobSlots <- struct{}{}
	}
	e.pressPDF(t, "alice")
	if slot := e.jobSlot(t, "alice"); !strings.Contains(slot, ">queued</span>") {
		t.Fatalf("a job behind busy workers:\n%s", slot)
	}
	if err := e.srv.Store.Transition("acme", fdir, workflow.Withdraw, "dup", wDora); err != nil {
		t.Fatal(err)
	}
	for range exportJobsAtOnce {
		<-e.srv.jobSlots
	}
	slot := e.jobEnded(t, "alice")
	if !strings.Contains(slot, ">failed</span>") || !strings.Contains(slot, "F-001 is withdrawn") {
		t.Fatalf("the job of a withdrawn finding:\n%s", slot)
	}
	if h, _ := e.srv.Store.DB().Exports("acme", 10); len(h) != 0 {
		t.Fatalf("a refused job was recorded: %+v", h)
	}
	if recs := e.log.With("export job ended"); len(recs) != 1 || recs[0].Str("outcome") != "refused" {
		t.Fatalf("the job's log line: %v", recs)
	}
}

// The server's stop cancels a job that runs: Close returns once it ended,
// pandoc's folder is gone, and nothing is recorded as the account's.
func TestPDFJobStop(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	e.pressPDF(t, "alice")
	e.pandocStarted(t)
	if left, _ := filepath.Glob(filepath.Join(tmp, "yars-export-*")); len(left) != 1 {
		t.Fatalf("pandoc's folder while it runs: %v", left)
	}
	e.srv.Close()
	if left, _ := filepath.Glob(filepath.Join(tmp, "yars-export-*")); len(left) != 0 {
		t.Fatalf("pandoc's folder after the stop: %v", left)
	}
	if h, _ := e.srv.Store.DB().Exports("acme", 10); len(h) != 0 {
		t.Fatalf("a stopped job was recorded: %+v", h)
	}
	if recs := e.log.With("export job ended"); len(recs) != 1 || recs[0].Str("outcome") != "stopped" {
		t.Fatalf("the job's log line: %v", recs)
	}
	// a press after the stop is refused
	rec := e.do(t, "bob", "POST", "/e/acme/export", url.Values{"download": {"pdf"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a press after the stop: %d", rec.Code)
	}
}

// A destination that makes a PDF is a job too, and so is its Retry: the
// press answers at once, the file waits in the slot and the history row is
// the destination's.
func TestPDFDestinationJob(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	// fails until the test makes "go" beside it
	e.exporters(t, `#!/bin/sh
out=""
while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done
if [ ! -e "$(dirname "$0")/go" ]; then echo 'not yet' >&2; exit 1; fi
cat > "$out"
`)
	if err := os.WriteFile(filepath.Join(e.srv.Export.Dir, "pdf.yaml"), []byte("name: Client report (PDF)\ntype: pandoc\nformat: pdf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"pdf"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/export" {
		t.Fatalf("the PDF destination's press: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, ">failed</span>") || !strings.Contains(slot, "not yet") {
		t.Fatalf("the failed send's slot:\n%s", slot)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 1 || h[0].OK || h[0].Destination != "pdf" {
		t.Fatalf("history %+v", h)
	}
	retry := "/e/acme/export/history/" + strconv.FormatInt(h[0].ID, 10) + "/retry"
	if b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String(); !strings.Contains(b, `formaction="`+retry+`"`) {
		t.Fatal("the failed send offers no Retry")
	}
	e.openGate(t)
	rec = e.do(t, "dora", "POST", retry, url.Values{}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/export" {
		t.Fatalf("Retry: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	slot := e.jobEnded(t, "dora")
	if !strings.Contains(slot, ">ready</span>") {
		t.Fatalf("the retried send's slot:\n%s", slot)
	}
	if rec := e.do(t, "dora", "GET", jobDownload(t, slot), nil, nil); rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Disposition"), `filename="acme.pdf"`) {
		t.Fatalf("the retried file: %d", rec.Code)
	}
	h, _ = e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 2 || !h[0].OK || h[0].Destination != "pdf" {
		t.Fatalf("history after Retry %+v", h)
	}
	if e.status(t) != "complete" {
		t.Fatal("a file destination marked reported")
	}
}

// The Word report and a destination that makes one are jobs as a PDF is: the
// press leads to the page, and the file waits in the slot. Neither waits for
// the PDF workers, which a long PDF keeps for minutes.
func TestWordJob(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	for range exportJobsAtOnce { // every PDF worker busy
		e.srv.jobSlots <- struct{}{}
	}
	for _, c := range []struct{ user, kind, dest, status string }{
		{"alice", "download", "download:docx", "complete"},
		{"dora", "dest", "docx", "reported"}, // its file says mark_reported
	} {
		slot := e.made(t, c.user, c.kind, "docx")
		if !strings.Contains(slot, ">ready</span>") || !strings.Contains(slot, "acme.docx") {
			t.Fatalf("%s: the slot:\n%s", c.dest, slot)
		}
		file := e.do(t, c.user, "GET", jobDownload(t, slot), nil, nil)
		if file.Code != 200 || !strings.Contains(file.Header().Get("Content-Disposition"), `filename="acme.docx"`) {
			t.Fatalf("%s: the download: %d %v", c.dest, file.Code, file.Header())
		}
		if h, _ := e.srv.Store.DB().Exports("acme", 10); len(h) == 0 || h[0].Destination != c.dest || !h[0].OK || h[0].By != c.user {
			t.Fatalf("%s: history %+v", c.dest, h)
		}
		if got := e.status(t); got != c.status {
			t.Fatalf("%s: the finding is %s, want %s", c.dest, got, c.status)
		}
	}
}

// failThenGatedPandoc is a fake pandoc that fails its first run and then
// works as gatedPandoc.
const failThenGatedPandoc = `#!/bin/sh
out=""
while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done
d=$(dirname "$0")
if [ ! -e "$d/failed" ]; then : > "$d/failed"; echo 'not yet' >&2; exit 1; fi
: > "$d/started"
while [ ! -e "$d/go" ]; do sleep 0.02; done
cat > "$out"
`

// failedPDFSend makes dora's send to a PDF destination fail and returns the
// address of its Retry.
func (e *env) failedPDFSend(t *testing.T) string {
	t.Helper()
	e.exporters(t, failThenGatedPandoc)
	if err := os.WriteFile(filepath.Join(e.srv.Export.Dir, "pdf.yaml"), []byte("name: Client report (PDF)\ntype: pandoc\nformat: pdf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"pdf"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("the PDF destination's press: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, ">failed</span>") {
		t.Fatalf("the first send's slot:\n%s", slot)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 1 || h[0].OK {
		t.Fatalf("history %+v", h)
	}
	return "/e/acme/export/history/" + strconv.FormatInt(h[0].ID, 10) + "/retry"
}

// pressRetry presses retry as user and wants the redirect to the page.
func (e *env) pressRetry(t *testing.T, user, retry string) {
	t.Helper()
	rec := e.do(t, user, "POST", retry, url.Values{}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/export" {
		t.Fatalf("%s's Retry: %d %q", user, rec.Code, rec.Header().Get("Location"))
	}
}

// keepsRetry wants dora's failed send to be the only row, its finding
// still to retry, and its Retry on the page.
func (e *env) keepsRetry(t *testing.T, retry string) {
	t.Helper()
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 1 {
		t.Fatalf("a row was added: %+v", h)
	}
	if items := itemsOf(h[0]); len(items) != 1 || !items[0].retryable() {
		t.Fatalf("the failed send's finding: %+v", items)
	}
	if b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String(); !strings.Contains(b, `formaction="`+retry+`"`) {
		t.Fatal("the failed send lost its Retry")
	}
}

// A PDF destination's Retry claims the failed send's findings when its job
// leaves the queue. The server's stop while the job waits or while its PDF
// is made, and a refusal when it leaves the queue, leave the failed send its
// Retry and add no row. Of two Retries of one send, the one that leaves the
// queue second is refused.
func TestPDFRetryJobClaim(t *testing.T) {
	busy := func(e *env) { // every worker busy: a job waits in the queue
		for range exportJobsAtOnce {
			e.srv.jobSlots <- struct{}{}
		}
	}
	free := func(e *env) {
		for range exportJobsAtOnce {
			<-e.srv.jobSlots
		}
	}
	t.Run("stopped while queued", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		retry := e.failedPDFSend(t)
		busy(e)
		e.pressRetry(t, "dora", retry)
		if slot := e.jobSlot(t, "dora"); !strings.Contains(slot, ">queued</span>") {
			t.Fatalf("the Retry's slot:\n%s", slot)
		}
		e.srv.Close()
		e.keepsRetry(t, retry)
	})
	t.Run("stopped while made", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		retry := e.failedPDFSend(t)
		e.pressRetry(t, "dora", retry)
		e.pandocStarted(t)
		e.srv.Close()
		e.keepsRetry(t, retry)
		if recs := e.log.With("export job ended"); len(recs) != 2 || recs[1].Str("outcome") != "stopped" {
			t.Fatalf("the jobs' log lines: %v", recs)
		}
	})
	t.Run("refused", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		retry := e.failedPDFSend(t)
		busy(e)
		e.pressRetry(t, "dora", retry)
		if err := e.srv.Store.Transition("acme", fdir, workflow.Withdraw, "dup", wDora); err != nil {
			t.Fatal(err)
		}
		free(e)
		if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, "F-001 is withdrawn") {
			t.Fatalf("the refused Retry's slot:\n%s", slot)
		}
		e.keepsRetry(t, retry)
	})
	t.Run("two retries", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		retry := e.failedPDFSend(t)
		e.openGate(t)
		busy(e)
		e.pressRetry(t, "dora", retry)
		e.pressRetry(t, "alice", retry) // the author may send it too
		free(e)
		slots := e.jobEnded(t, "dora") + e.jobEnded(t, "alice")
		if strings.Count(slots, ">ready</span>") != 1 || strings.Count(slots, ">already retried</span>") != 1 {
			t.Fatalf("the two Retries' slots:\n%s", slots)
		}
		h, _ := e.srv.Store.DB().Exports("acme", 10)
		if len(h) != 2 || !h[0].OK {
			t.Fatalf("history %+v", h)
		}
		if items := itemsOf(h[1]); len(items) != 1 || items[0].retryable() {
			t.Fatalf("the failed send's finding after its Retry: %+v", items)
		}
	})
}
