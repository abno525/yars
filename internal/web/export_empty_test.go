package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

// noFinding wants that the preview, the downloads and an issue of acme with
// nothing ticked are refused with why.
func (e *env) noFinding(t *testing.T, what, why string) {
	t.Helper()
	alert := `<p class="alert" role="alert" title="` + why + `">`
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"the preview": e.do(t, "dora", "GET", "/e/acme/export/preview", nil, nil),
		"the PDF":     e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {"pdf"}}, nil),
		"the CSV":     e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {"csv"}}, nil),
		"the Issue":   e.do(t, "dora", "GET", issuePath, nil, nil),
	} {
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), alert) {
			t.Errorf("%s, %s: %d, want %q", what, name, rec.Code, why)
		}
	}
}

// A test that found nothing has a report too: with no finished finding in the
// engagement there is nothing to tick, and every document is made without one.
// With a finished one, a report without a tick is a mistake and is refused. A
// send needs a finding always.
func TestReportWithoutFindings(t *testing.T) {
	e := setupSerial(t) // F-001 is a draft
	e.exporters(t, fakePandoc)
	if rec := e.do(t, "dora", "GET", "/e/acme/export/preview", nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<h1 id="rp-findings">`) {
		t.Errorf("the preview: %d", rec.Code)
	}
	for _, id := range []string{"pdf", "docx"} {
		if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {id}}, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d", id, rec.Code)
		}
		jobDownload(t, e.jobEnded(t, "dora"))
	}
	for _, id := range []string{"zip", "full", "csv", "json", "sarif"} {
		if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {id}}, nil); rec.Code != http.StatusOK || rec.Header().Get("Content-Disposition") == "" {
			t.Errorf("%s: %d", id, rec.Code)
		}
	}
	// the withdrawn findings can be listed all the same
	wd := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "other"})
	if rec := e.do(t, "dora", "GET", "/e/acme/export/preview?withdrawn="+wd, nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Verbose banner") {
		t.Errorf("the preview with a withdrawn finding: %d", rec.Code)
	}
	if rec := e.do(t, "dora", "GET", issuePath, nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<span class="flabel">Findings</span><span class="fvalue mono">0 of 0</span>`) {
		t.Errorf("the Issue page: %d", rec.Code)
	}
	if rec := e.pressIssue(t, "dora", "0.1 draft", issueNote); rec.Code != http.StatusSeeOther {
		t.Fatalf("the issue: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, "acme-0.1-draft.pdf") {
		t.Errorf("the issue:\n%s", slot)
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"docx"}}, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "select at least one finding") {
		t.Errorf("a send of nothing: %d", rec.Code)
	}

	// a finding that cannot be read may be a finished one
	bad := filepath.Join(e.srv.Store.Repo().Dir, "engagements", "acme", "findings", "F-009-broken")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "finding.md"), []byte("---\n: [\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.noFinding(t, "with a broken finding", "F-009 cannot be read")
	if err := os.RemoveAll(bad); err != nil {
		t.Fatal(err)
	}
	e.toComplete(t)
	e.noFinding(t, "with a finished finding", "select at least one finding")
}

// A finding finished while the report without one is made refuses its issue.
func TestIssueWithoutFindingsIsStale(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	if rec := e.pressIssue(t, "dora", "0.1 draft", issueNote); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
	e.toComplete(t)
	e.openGate(t)
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, ">failed</span>") {
		t.Errorf("issued without the finding:\n%s", slot)
	}
	if is, err := e.srv.Store.DB().Issues("acme"); err != nil || len(is) != 0 {
		t.Errorf("issued %+v, %v", is, err)
	}
}

// The history says that a report without findings failed, and why.
func TestFailedReportWithoutFindings(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, "#!/bin/sh\necho 'pandoc: boom' >&2\nexit 1\n")
	if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {"pdf"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, ">failed</span>") {
		t.Fatalf("the job:\n%s", slot)
	}
	recs, err := e.srv.Store.DB().Exports("acme", 5)
	if err != nil || len(recs) != 1 || recs[0].OK || recs[0].Error == "" {
		t.Errorf("the history: %+v, %v", recs, err)
	}
}
