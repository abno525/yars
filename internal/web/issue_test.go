package web

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// issueNote is the line on what changed in these tests.
const issueNote = "Marker4t8z: payment area added"

// issue issues version v of eng's findings in dirs as dora, a PDF, as the job
// does once it has left the queue.
func (e *env) issue(ctx context.Context, eng, v, status string, dirs ...string) (export.Result, error) {
	f, err := e.srv.issueJob(wDora, eng, ticks{Findings: dirs}, v, status, issueNote, "pdf")(ctx)
	return f.Result, err
}

// issueWhile is issue of F-001 with change made while pandoc waits. It needs
// the gated pandoc.
func (e *env) issueWhile(t *testing.T, eng, v, status string, change func()) (export.Result, error) {
	t.Helper()
	t.Cleanup(func() { e.openGate(t) })
	type done struct {
		res export.Result
		err error
	}
	ended := make(chan done, 1)
	go func() {
		res, err := e.issue(context.Background(), eng, v, status, fdir)
		ended <- done{res, err}
	}()
	e.pandocStarted(t)
	change()
	e.openGate(t)
	d := <-ended
	return d.res, d.err
}

// issuedOf are the issued versions of eng, newest first.
func (e *env) issuedOf(t *testing.T, eng string) []db.ReportIssue {
	t.Helper()
	is, err := e.srv.Store.DB().Issues(eng)
	if err != nil {
		t.Fatal(err)
	}
	return is
}

// notIssued wants err to say why, and nothing of eng issued: no row and no
// file. A PDF that was made is a failed row in the history (made).
func (e *env) notIssued(t *testing.T, eng string, err error, why string, made bool) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), why) {
		t.Errorf("the job's error: %v, want %q", err, why)
	}
	if is := e.issuedOf(t, eng); len(is) != 0 {
		t.Errorf("issued all the same: %+v", is)
	}
	if files, _ := os.ReadDir(filepath.Join(e.dir, ".yars", "issued", eng)); len(files) != 0 {
		t.Errorf("a file is left: %v", files)
	}
	h, _ := e.srv.Store.DB().Exports(eng, 10)
	switch {
	case !made && len(h) != 0:
		t.Errorf("a refusal before the PDF is in the history: %+v", h)
	case made && (len(h) != 1 || h[0].OK || !strings.HasSuffix(h[0].Destination, ", failed") || !strings.Contains(h[0].Error, why)):
		t.Errorf("history %+v", h)
	}
}

// headOf is the newest commit of eng's repository.
func (e *env) headOf(t *testing.T, eng string) string {
	t.Helper()
	er, err := e.srv.Store.EngRepo(eng)
	if err != nil {
		t.Fatal(err)
	}
	h, err := er.Head()
	if err != nil || h == "" {
		t.Fatalf("head %q %v", h, err)
	}
	return h
}

// The job keeps the very file it gives: its version is printed in it, its
// document control lists the versions before it, and its row names the commit
// it was made from. The history and the audit log have one row each, and
// nothing is marked reported.
func TestIssueKeepsTheFile(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	ctx := context.Background()
	res, err := e.issue(ctx, "acme", "0.1", store.IssueDraft, fdir)
	if err != nil {
		t.Fatal(err)
	}
	row, b, err := e.srv.Store.IssueFile("acme", "0.1")
	if err != nil || !bytes.Equal(b, res.Data) || len(b) == 0 {
		t.Fatalf("the stored file: %d bytes, the job's %d, %v", len(b), len(res.Data), err)
	}
	if res.Filename != "acme-0.1-draft.pdf" || row.Filename != res.Filename || row.Status != store.IssueDraft || row.By != "dora" || row.Note != issueNote || row.Findings != `["F-001"]` || row.Commit != e.headOf(t, "acme") {
		t.Errorf("%s, row %+v", res.Filename, row)
	}
	day := func(r db.ReportIssue) string {
		at, err := time.Parse(time.RFC3339, r.TS)
		if err != nil {
			t.Fatal(err)
		}
		return at.Local().Format(time.DateOnly)
	}
	line := func(r db.ReportIssue) string {
		return "<tr><td>" + r.Version + "</td><td>" + r.Status + "</td><td>" + day(r) + "</td><td>dora</td><td>" + issueNote + "</td></tr>\n"
	}
	if x := string(b); !strings.Contains(x, "Penetration test report · version 0.1 draft<") || !strings.Contains(x, "<tbody>\n"+line(row)+"</tbody>") {
		t.Errorf("the file:\n%s", x)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 1 || h[0].Destination != "download:issue 0.1 draft" || !h[0].OK || h[0].By != "dora" {
		t.Errorf("history %+v", h)
	}
	if l, _ := e.srv.Store.DB().AuditLog(10); len(l) < 2 || l[0].Action != "export" || l[0].Detail != "issue 0.1 draft, 1 findings" || l[1].Action == "export" {
		t.Errorf("audit %+v", l)
	}
	if e.status(t) != "complete" {
		t.Error("the issue marked its finding reported")
	}

	res, err = e.issue(ctx, "acme", "1.0", store.IssueFinal, fdir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Filename != "acme-1.0.pdf" {
		t.Errorf("a final version's file is %s", res.Filename)
	}
	// oldest first
	is := e.issuedOf(t, "acme")
	if x := string(res.Data); len(is) != 2 || !strings.Contains(x, "Penetration test report · version 1.0<") || !strings.Contains(x, "<tbody>\n"+line(is[1])+line(is[0])+"</tbody>") {
		t.Errorf("the second file:\n%s", x)
	}
	if strings.Contains(e.log.Text(), "Marker4t8z") {
		t.Errorf("the line on what changed is in the log:\n%s", e.log.Text())
	}
}

// An issued version keeps its findings in the order its report numbers them,
// whatever order the form has: by severity, and in the team's order.
func TestIssueFindingsInReportOrder(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t) // low, F-001 is high
	e.exporters(t, fakePandoc)
	issued := func(v, want string, dirs ...string) {
		t.Helper()
		if _, err := e.issue(context.Background(), "acme", v, store.IssueDraft, dirs...); err != nil {
			t.Fatal(err)
		}
		if is := e.issuedOf(t, "acme"); is[0].Version != v || is[0].Findings != want {
			t.Errorf("version %s has %s, want %s", is[0].Version, is[0].Findings, want)
		}
	}
	issued("0.1", `["F-001","F-002"]`, f2, fdir)
	if err := e.srv.Store.SetReportOrder("acme", []string{"F-002", "F-001"}, store.BodyHash(""), wAlice); err != nil {
		t.Fatal(err)
	}
	issued("0.2", `["F-002","F-001"]`, fdir, f2)
}

// What the report holds is changed while pandoc runs: the file is no longer
// the report, and it is not issued. Another finding is not in it, and may
// change.
func TestIssueRefusedWhenTheReportChanges(t *testing.T) {
	const why = "the report changed while the file was made; issue again"
	start := func(t *testing.T) *env {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		return e
	}
	t.Run("a section", func(t *testing.T) {
		e := start(t)
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
			if err := e.srv.Store.UpdateReportSection("acme", "Executive summary", "Two issues.", "", e.authorOf(wAlice)); err != nil {
				t.Error(err)
			}
		})
		e.notIssued(t, "acme", err, why, true)
	})
	t.Run("the name", func(t *testing.T) {
		e := start(t)
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
			eng, err := e.srv.Store.Engagement("acme")
			if err != nil {
				t.Error(err)
			}
			eng.Name = "ACME Portal"
			if err := e.srv.Store.UpdateEngagement(eng, wDora); err != nil {
				t.Error(err)
			}
		})
		e.notIssued(t, "acme", err, why, true)
	})
	t.Run("the overall risk", func(t *testing.T) {
		e := start(t)
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
			e.saveSettings(t, "dora", http.StatusSeeOther, "risk", "high", "risk_was", "")
		})
		e.notIssued(t, "acme", err, why, true)
	})
	t.Run("the order", func(t *testing.T) {
		e := start(t)
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
			if err := e.srv.Store.SetReportOrder("acme", []string{"F-001"}, store.BodyHash(""), wAlice); err != nil {
				t.Error(err)
			}
		})
		e.notIssued(t, "acme", err, why, true)
	})
	t.Run("another finding", func(t *testing.T) {
		e := start(t)
		f2 := e.secondComplete(t)
		before := e.headOf(t, "acme")
		if _, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
			if err := e.srv.Store.UpdateSection("acme", f2, "Impact", "Changed.", "", wDora); err != nil {
				t.Error(err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if is := e.issuedOf(t, "acme"); len(is) != 1 || is[0].Commit != before || e.headOf(t, "acme") == before {
			t.Fatalf("issued %+v, made from %s", is, before)
		}
	})
	// a retest's result is in the database: no commit shows its change, and
	// the finding stays complete
	t.Run("a retest result", func(t *testing.T) {
		e := start(t)
		e.completeRetest(t)
		_, err := e.issueWhile(t, "rt", "0.1", store.IssueDraft, func() { e.retestFixed(t) })
		e.notIssued(t, "rt", err, why, true)
	})
}

// completeRetest makes rt, a retest of acme, whose one finding is complete
// and not fixed.
func (e *env) completeRetest(t *testing.T) {
	t.Helper()
	st := e.srv.Store
	if err := st.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{fdir}, "", wDora); err != nil {
		t.Fatal(err)
	}
	st.SetRetestResult("rt", fdir, "not_fixed", wDora)
	st.SetReviewers("rt", fdir, []string{"bob"}, wDora)
	st.UpdateSeverity("rt", fdir, "high", "", wDora)
	st.Transition("rt", fdir, workflow.Submit, "", wDora)
	st.Transition("rt", fdir, workflow.Clear, "", wBob)
	if err := st.Transition("rt", fdir, workflow.Approve, "", wDora); err != nil {
		t.Fatal(err)
	}
}

// retestFixed sets the result of completeRetest's finding to fixed. The
// finding stays complete, and no commit shows the change.
func (e *env) retestFixed(t *testing.T) {
	t.Helper()
	before := e.headOf(t, "rt")
	if err := e.srv.Store.SetRetestResult("rt", fdir, "fixed", wDora); err != nil {
		t.Error(err)
	}
	if got := e.statusOf(t, "rt", fdir); got != "complete" || e.headOf(t, "rt") != before {
		t.Errorf("the finding is %s, or a commit was made: this test shows nothing", got)
	}
}

// waitsForLock waits until a job waits for eng's lock.
func (e *env) waitsForLock(t *testing.T, eng string) {
	t.Helper()
	waitUntil(t, "the job to wait for the engagement's lock", func() bool {
		return slices.ContainsFunc(e.srv.Store.LockStates(), func(l store.LockState) bool { return l.Eng == eng && l.Waiting > 0 })
	})
}

// A status and a retest result are in the database only, and their changes
// take no lock: one made while the finished PDF waits for the engagement's
// lock (a push holds it) refuses the issue too.
func TestIssueRefusedBehindTheLock(t *testing.T) {
	behind := func(t *testing.T, e *env, eng string, change func()) error {
		_, err := e.issueWhile(t, eng, "0.1", store.IssueDraft, func() {
			unlock := e.srv.Store.LockEngagement(eng)
			go func() {
				defer unlock()
				e.waitsForLock(t, eng)
				change()
			}()
		})
		return err
	}
	t.Run("reopened", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		err := behind(t, e, "acme", func() {
			if err := e.srv.Store.Transition("acme", fdir, workflow.Reopen, "wrong host", wDora); err != nil {
				t.Error(err)
			}
		})
		e.notIssued(t, "acme", err, "F-001 is verification", true)
		if got := jobOutcome(err); got != "refused" {
			t.Errorf("the log says %s", got)
		}
	})
	t.Run("a retest result", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		e.completeRetest(t)
		err := behind(t, e, "rt", func() { e.retestFixed(t) })
		e.notIssued(t, "rt", err, "the report changed while the file was made; issue again", true)
		if got := jobOutcome(err); got != "refused" {
			t.Errorf("the log says %s", got)
		}
	})
}

// A purge can hold the engagement's lock for hours. The server's stop does
// not wait for it, and nothing is issued after.
func TestIssueStoppedBehindTheLock(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	if rec := e.pressIssue(t, "dora", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
	e.pandocStarted(t)
	unlock := e.srv.Store.LockEngagement("acme")
	e.openGate(t)
	e.waitsForLock(t, "acme")
	closed := make(chan struct{})
	go func() { e.srv.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the stop waits for a job that waits for the lock")
	}
	unlock()
	<-closed
	if recs := e.log.With("export job ended"); len(recs) != 1 || recs[0].Str("outcome") != "stopped" {
		t.Errorf("the log: %v", recs)
	}
	if files, _ := os.ReadDir(filepath.Join(e.dir, ".yars", "issued", "acme")); len(files) != 0 {
		t.Errorf("issued after the stop: %v", files)
	}
}

// A job that waits for the lock keeps a PDF worker: it gives up after the
// time an export has, before the PDF is made and after.
func TestIssueBusyEngagement(t *testing.T) {
	const why = "the engagement is busy; issue again"
	t.Run("before the PDF", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		e.openGate(t)
		e.srv.Export.Timeout = 100 * time.Millisecond
		defer e.srv.Store.LockEngagement("acme")()
		_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
		e.notIssued(t, "acme", err, why, false)
		if got := jobOutcome(err); got != "timeout" {
			t.Errorf("the log says %s", got)
		}
		if _, err := os.Stat(filepath.Join(e.pandocDir(), "started")); err == nil {
			t.Error("a PDF was made")
		}
	})
	t.Run("after the PDF", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		e.srv.Export.Timeout = 2 * time.Second
		unlock := func() {}
		defer func() { unlock() }()
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() { unlock = e.srv.Store.LockEngagement("acme") })
		e.notIssued(t, "acme", err, why, true)
	})
}

// The newest version is removed and issued again under its number while the
// PDF of the next one is made: that PDF's document control has the version
// that is gone.
func TestIssueRefusedWhenAVersionIsReplaced(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	_, err := e.issueWhile(t, "acme", "1.0", store.IssueFinal, func() {
		if err := e.srv.Store.RemoveIssue("acme", "0.1", wDora); err != nil {
			t.Error(err)
		}
		e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	})
	if is := e.issuedOf(t, "acme"); !errors.Is(err, store.ErrIssueStale) || len(is) != 1 || is[0].Version != "0.1" {
		t.Errorf("%v, issued %+v", err, is)
	}
}

// Who lost the right to issue while the PDF was made issues nothing.
func TestIssueRefusedWithoutTheRole(t *testing.T) {
	for what, set := range map[string]string{"another role": "role = 'pentester'", "disabled": "disabled = 1"} {
		t.Run(what, func(t *testing.T) {
			e := setupSerial(t)
			e.toComplete(t)
			e.exporters(t, gatedPandoc)
			_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
				if _, err := e.srv.Store.DB().Exec("UPDATE users SET " + set + " WHERE username = 'dora'"); err != nil {
					t.Error(err)
				}
			})
			e.notIssued(t, "acme", err, "only a director can issue a report", true)
			if got := jobOutcome(err); got != "refused" {
				t.Errorf("the log says %s", got)
			}
		})
	}
}

// A save whose commit fails puts the file back. The job reads under the lock
// that the save holds, so it never prints a text that no commit has.
func TestIssueReadsCommittedText(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	p := filepath.Join(e.dir, "engagements", "acme", "report", "executive-summary.md")
	unlock := e.srv.Store.LockEngagement("acme")
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte("Nevercommitted\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer unlock()
		e.waitsForLock(t, "acme")
		os.Remove(p)
	}()
	res, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	if err != nil || len(res.Data) == 0 || bytes.Contains(res.Data, []byte("Nevercommitted")) {
		t.Errorf("%v, %d bytes, the text is in them: %v", err, len(res.Data), bytes.Contains(res.Data, []byte("Nevercommitted")))
	}
}

// A finding that is reopened while pandoc runs may no longer leave, and no
// commit shows it.
func TestIssueRefusedWhenReopened(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	before := e.headOf(t, "acme")
	_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
		if err := e.srv.Store.Transition("acme", fdir, workflow.Reopen, "wrong host", wDora); err != nil {
			t.Error(err)
		}
	})
	if e.headOf(t, "acme") != before {
		t.Fatal("the reopening made a commit: this test shows nothing")
	}
	e.notIssued(t, "acme", err, "F-001 is "+e.status(t), true)
}

func TestIssueRefusedWhenArchived(t *testing.T) {
	t.Run("while the PDF is made", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
			if err := e.srv.Store.Archive("acme", wDora); err != nil {
				t.Error(err)
			}
		})
		e.notIssued(t, "acme", err, store.ErrArchived.Error(), true)
		if got := jobOutcome(err); got != "refused" {
			t.Errorf("the log says %s", got)
		}
	})
	t.Run("while the job waits", func(t *testing.T) {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, fakePandoc)
		job := e.srv.issueJob(wDora, "acme", ticks{Findings: []string{fdir}}, "0.1", store.IssueDraft, issueNote, "pdf")
		if err := e.srv.Store.Archive("acme", wDora); err != nil {
			t.Fatal(err)
		}
		_, err := job(context.Background())
		e.notIssued(t, "acme", err, store.ErrArchived.Error(), false)
	})
}

// What cannot be printed refuses the issue before a PDF is made: a download
// leaves out a report section that cannot be read, the issued report must not.
func TestIssueRefusedWithoutASection(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	e.openGate(t)
	if err := os.MkdirAll(filepath.Join(e.dir, "engagements", "acme", "report", "executive-summary.md"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "Executive summary", false)
	if _, err := os.Stat(filepath.Join(e.pandocDir(), "started")); err == nil {
		t.Error("a PDF was made")
	}
}

// Nor may it lack a picture that is there and cannot be read: a download says
// "image removed" in its place.
func TestIssueRefusedWithoutAPicture(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	e := setupSerial(t)
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 40, 20))); err != nil {
		t.Fatal(err)
	}
	name, err := e.srv.Store.AddAttachment("acme", fdir, "shot.png", b.Bytes(), wDora)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Look: ![proof](attachments/"+name+")", "", wDora); err != nil {
		t.Fatal(err)
	}
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	p := filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "attachments", name)
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	_, err = e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "a picture of F-001 cannot be read", true)
	if got := jobOutcome(err); got != "refused" {
		t.Errorf("the log says %s", got)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir); err != nil || !bytes.Contains(res.Data, []byte(`src="picture-1.png"`)) {
		t.Errorf("a picture that can be read: %v", err)
	}
}

// reportPicture adds a picture to the report sections and shows it in the
// summary; it returns its name and its path on disk.
func (e *env) reportPicture(t *testing.T) (name, file string) {
	t.Helper()
	name, err := e.srv.Store.AddReportAttachment("acme", "shot.png", testPNG(t, color.White), wAlice)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.UpdateReportSection("acme", "Executive summary", "Look: ![proof](attachments/"+name+")", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	return name, filepath.Join(e.dir, "engagements", "acme", "report", "attachments", name)
}

// A picture of the report sections that is there and cannot be read refuses
// the issue as a finding's does; one that is not there prints as removed.
func TestIssueRefusedWithoutAReportPicture(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	e := setupSerial(t)
	_, p := e.reportPicture(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "a picture of the report sections cannot be read", true)
	if got := jobOutcome(err); got != "refused" {
		t.Errorf("the log says %s", got)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir); err != nil || !bytes.Contains(res.Data, []byte(`src="picture-1.png"`)) {
		t.Errorf("a picture that can be read: %v", err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if res, err := e.issue(context.Background(), "acme", "0.2", store.IssueDraft, fdir); err != nil || !bytes.Contains(res.Data, []byte("[image removed: proof]")) {
		t.Errorf("a picture that is not there: %v", err)
	}
}

func TestIssueRefusedReportPictureChanged(t *testing.T) {
	e := setupSerial(t)
	name, _ := e.reportPicture(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
		if err := e.srv.Store.RedactReportAttachment("acme", name, "", testPNG(t, color.Black), wAlice); err != nil {
			t.Error(err)
		}
	})
	e.notIssued(t, "acme", err, "the report changed while the file was made; issue again", true)
}

// A brand that does not open refuses the PDF, and so the issue.
func TestIssueRefusedWithoutItsBrand(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.useBrand(t, "gone")
	_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "brand gone: .yars/brands/gone.yaml not found", true)
}

// Of two jobs for one version, one issues it. A version whose document control
// lacks one that was issued meanwhile is refused, and so is, before its PDF is
// made, one that is there or is not the next.
func TestIssueVersionTaken(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	ended := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
			ended <- err
		}()
	}
	waitUntil(t, "two PDFs to be made", func() bool {
		made, _ := filepath.Glob(filepath.Join(tmp, "yars-export-*"))
		return len(made) == 2
	})
	e.openGate(t)
	one, two := <-ended, <-ended
	if one != nil {
		one, two = two, one
	}
	if one != nil || !errors.Is(two, store.ErrIssueTaken) || jobOutcome(two) != "refused" {
		t.Fatalf("two jobs for 0.1: %v and %v", one, two)
	}
	if is := e.issuedOf(t, "acme"); len(is) != 1 {
		t.Fatalf("issued %+v", is)
	}
	if _, _, err := e.srv.Store.IssueFile("acme", "0.1"); err != nil {
		t.Fatalf("the file after the second job: %v", err)
	}

	e.exporters(t, gatedPandoc) // a new gate
	_, err := e.issueWhile(t, "acme", "1.0", store.IssueFinal, func() {
		e.keepIssue(t, wDora, "0.2", store.IssueDraft)
	})
	if !errors.Is(err, store.ErrIssueStale) || jobOutcome(err) != "refused" {
		t.Fatalf("1.0 beside 0.2: %v", err)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	if is := e.issuedOf(t, "acme"); len(is) != 2 || is[0].Version != "0.2" || len(h) != 1 || h[0].Destination != "download:issue 1.0 final, failed" {
		t.Fatalf("issued %+v, history %+v", is, h)
	}

	e.exporters(t, gatedPandoc)
	for v, want := range map[string]error{"0.1": store.ErrIssueTaken, "0.4": store.ErrInvalidValue} {
		if _, err := e.issue(context.Background(), "acme", v, store.IssueDraft, fdir); !errors.Is(err, want) || jobOutcome(err) != "refused" {
			t.Errorf("%s after 0.2: %v", v, err)
		}
	}
	if _, err := os.Stat(filepath.Join(e.pandocDir(), "started")); err == nil {
		t.Error("a PDF was made for a version that cannot follow")
	}
}

// The server's stop cuts an issue off: nothing is issued, and nothing is
// recorded as the account's failure.
func TestIssueStopped(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	ctx, cancel := context.WithCancelCause(context.Background())
	ended := make(chan error, 1)
	go func() {
		_, err := e.issue(ctx, "acme", "0.1", store.IssueDraft, fdir)
		ended <- err
	}()
	e.pandocStarted(t)
	cancel(errStopping)
	err := <-ended
	if !errors.Is(err, errStopping) {
		t.Errorf("a stopped job: %v", err)
	}
	e.notIssued(t, "acme", err, errStopping.Error(), false)
}

// A change after head counts when it is to what a report of F-001 holds, also
// one that was taken back: the report may have been read in between. So does
// a head the history no longer has.
func TestChangedSince(t *testing.T) {
	dir := t.TempDir()
	r, err := gitrepo.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	write := func(p, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := r.Commit([]string{p}, "x", gitrepo.Author{Name: "dora", Email: "dora@yars.local"}); err != nil {
			t.Fatal(err)
		}
	}
	head := func() string {
		t.Helper()
		h, err := r.Head()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	check := func(what, since string, want bool) {
		t.Helper()
		if got, err := changedSince(r, since, []string{"F-001-x", "F-003-z"}); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", what, got, err, want)
		}
	}
	for _, p := range []string{"engagement.yaml", "findings/F-001-x/finding.md", "findings/F-001-xy/finding.md", "report/scope.md"} {
		write(p, "first\n")
	}
	check("nothing", head(), false)
	for p, want := range map[string]bool{
		"engagement.yaml": true, "report/scope.md": true, "findings/F-001-x/finding.md": true, "findings/F-003-z/attachments/a.png": true,
		"findings/F-001-xy/finding.md": false, "findings/F-002-y/finding.md": false, "workflow.yaml": false,
	} {
		h := head()
		write(p, "second\n")
		check(p, h, want)
	}
	h := head()
	write("report/scope.md", "third\n")
	write("report/scope.md", "second\n")
	check("a change that was taken back", h, true)

	// a push of a merge that keeps the older section: no commit of its own
	// touches it, the merge does
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write("report/scope.md", "fourth\n")
	h = head()
	git("checkout", "-q", "-b", "side", h+"~1")
	write("findings/F-002-y/finding.md", "side\n")
	git("merge", "-q", "-s", "ours", "-m", "merge", h)
	check("a merge that keeps the older section", h, true)

	h = head()
	write("findings/F-002-y/finding.md", "second\n")
	old := head()
	write("findings/F-002-y/finding.md", "third\n")
	if err := r.ResetTo(h); err != nil { // as a rewritten history lacks it
		t.Fatal(err)
	}
	check("a head that is not in the history", old, true)
}

// A version's date in the document control is the day on the server, as the
// report's own date: this server runs five and a half hours east of UTC. The
// rows are oldest first.
func TestControlRows(t *testing.T) {
	// in a child process, as TestPagesWriteTimesInUTC: the zone is the process's
	if os.Getenv("YARS_TEST_ZONE_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestControlRows$", "-test.count=1")
		cmd.Env = append(os.Environ(), "YARS_TEST_ZONE_CHILD=1", "TZ=Asia/Kolkata")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the test in a server at UTC+05:30: %v\n%s", err, out)
		}
		return
	}
	got := controlRows([]db.ReportIssue{ // newest first, as the database gives them
		{Version: "1.0", Status: "final", TS: "no time", By: "erin", Note: "Final report"},
		{Version: "0.2", Status: "draft", TS: "2026-03-01T22:40:00Z", By: "dora", Note: "Second"},
		{Version: "0.1", Status: "draft", TS: "2026-03-01T12:00:00Z", By: "dora", Note: "First"},
	})
	want := []export.IssueRow{
		{Version: "0.1", Status: "draft", Date: "2026-03-01", Author: "dora", Change: "First"},
		{Version: "0.2", Status: "draft", Date: "2026-03-02", Author: "dora", Change: "Second"},
		{Version: "1.0", Status: "final", Date: "no time", Author: "erin", Change: "Final report"},
	}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: %+v, want %+v", i, got[i], want[i])
		}
	}
}
