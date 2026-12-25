package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/wstg"
)

const coveragePreview = "/e/acme/export/preview?finding=" + fdir

// The preview has the chapter, and both lists of contents have it after the
// findings. A merged finding's row has the number of the one it went into; a
// finding the report does not have is not named.
func TestPreviewCoverage(t *testing.T) {
	e := setupSerial(t)
	other, err := e.srv.Store.CreateFinding("acme", "Missing HSTS", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.Store.CreateFinding("acme", "A draft", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.Merge("acme", other.Dir, fdir, wDora); err != nil {
		t.Fatal(err)
	}
	e.toComplete(t)
	preview := func() string {
		t.Helper()
		b := e.do(t, "alice", "GET", coveragePreview, nil, nil).Body.String()
		noInline(t, "the preview", b)
		return b
	}
	if b := preview(); strings.Contains(b, "rp-coverage") || strings.Contains(b, "Test coverage") {
		t.Error("the chapter is there without a state")
	}
	e.setCoverage(t, "INFO", store.CoverageRow{Test: "WSTG-INFO-01", State: store.CoverageTested, Findings: []string{"F-002", "F-003"}, Note: "by <hand>"})
	b := preview()
	wantAll(t, "the preview", b, `<h1 id="rp-coverage">Test coverage</h1>`, wstg.Credit, "<td>Tested</td><td>1</td><td>by &lt;hand&gt;</td>")
	_, chapter, _ := strings.Cut(b, `<h1 id="rp-coverage">`)
	for _, id := range []string{"F-002", "F-003"} {
		if strings.Contains(chapter, id) {
			t.Errorf("the chapter names %s", id)
		}
	}
	side := between(b, `<nav class="panel compact toc"`, "</nav>")
	const entry = `<a class="flush" href="#rp-coverage"><span class="mono tocn">4</span><span class="clip" title="Test coverage">Test coverage</span></a>`
	if i := strings.Index(side, entry); i < 0 || i < strings.Index(side, `href="#rp-F-001"`) || strings.Count(side, "Test coverage</span>") != 1 {
		t.Errorf("the page's contents:\n%s", side)
	}
}

// A file that does not load: the preview has no chapter, with a line in the log
// that does not quote the file, and no report is issued.
func TestExportCoverageBroken(t *testing.T) {
	const words = "report/coverage.yaml does not load"
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.writeCoverage(t, "tests: marker7q\n")
	if rec := e.do(t, "alice", "GET", coveragePreview, nil, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "rp-coverage") {
		t.Errorf("the preview: %d", rec.Code)
	}
	_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "the test coverage cannot be read", false)
	if recs := e.log.With("export: the coverage is not read"); len(recs) == 0 || recs[0].Str("eng") != "acme" || !strings.Contains(recs[0].Str("err"), words) {
		t.Errorf("no log line:\n%s", e.log.Text())
	}
	if strings.Contains(e.log.Text(), "marker7q") {
		t.Errorf("the log quotes the file:\n%s", e.log.Text())
	}
}

// A report whose test coverage changed while the file was made is not issued:
// by a commit, or by a merge that makes none. A merge that changes nothing the
// report prints does not stop it.
func TestIssueCoverageChanged(t *testing.T) {
	const why = "the report changed while the file was made; issue again"
	start := func(t *testing.T) (*env, []store.FindingRef) {
		e := setupSerial(t)
		var refs []store.FindingRef
		for _, title := range []string{"Two", "Three"} {
			ref, err := e.srv.Store.CreateFinding("acme", title, e.authorOf(wAlice))
			if err != nil {
				t.Fatal(err)
			}
			refs = append(refs, ref)
		}
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		e.setCoverage(t, "INFO", store.CoverageRow{Test: "WSTG-INFO-01", State: store.CoverageTested, Findings: []string{"F-002"}})
		return e, refs
	}
	merge := func(t *testing.T, e *env, src, dst string) func() {
		return func() {
			head := e.lastCommit(t)
			if err := e.srv.Store.Merge("acme", src, dst, wDora); err != nil {
				t.Error(err)
			}
			if got := e.lastCommit(t); got != head {
				t.Errorf("the merge made the commit %q", got)
			}
		}
	}
	t.Run("a commit", func(t *testing.T) {
		e, _ := start(t)
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() {
			e.setCoverage(t, "INPV", store.CoverageRow{Test: "WSTG-INPV-05", State: store.CoverageNotTested})
		})
		e.notIssued(t, "acme", err, why, true)
	})
	t.Run("a merge into the report", func(t *testing.T) {
		e, refs := start(t)
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, merge(t, e, refs[0].Dir, fdir))
		e.notIssued(t, "acme", err, why, true)
	})
	t.Run("a merge beside it", func(t *testing.T) {
		e, refs := start(t)
		if _, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, merge(t, e, refs[0].Dir, refs[1].Dir)); err != nil || len(e.issuedOf(t, "acme")) != 1 {
			t.Errorf("not issued: %v", err)
		}
	})
}
