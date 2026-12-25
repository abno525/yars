package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A part of the report that is there and cannot be read refuses each file that
// would lack it, and marks nothing reported. The CSV and the SARIF have only the
// findings, so of the parts their order alone. The preview is shown and says
// what is missing.
func TestFilesRefusedWithoutAPart(t *testing.T) {
	section := func(t *testing.T, e *env) {
		if err := os.MkdirAll(filepath.Join(e.dir, "engagements", "acme", "report", "executive-summary.md"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		spoil  func(*testing.T, *env)
		why    string
		inData bool // the CSV and the SARIF have it
	}{
		"section":  {section, "the report section Executive summary cannot be read", false},
		"order":    {func(t *testing.T, e *env) { e.writeOrder(t, "findings: F-001\n") }, "the order of the findings cannot be read", true},
		"targets":  {func(t *testing.T, e *env) { e.writeScope(t, "targets: x\n") }, "the targets cannot be read", false},
		"coverage": {func(t *testing.T, e *env) { e.writeCoverage(t, "tests: x\n") }, "the test coverage cannot be read", false},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupSerial(t)
			e.toComplete(t)
			both := []string{fdir, e.secondComplete(t)}
			e.exporters(t, fakePandoc)
			if err := os.WriteFile(filepath.Join(e.dir, ".yars", "exporters", "confluence.yaml"), []byte("name: Confluence HTML\ntype: confluence\nmark_reported: true\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			c.spoil(t, e)
			download := func(id string) (int, string) {
				rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {id}, "finding": both}, nil)
				return rec.Code, rec.Body.String()
			}
			for _, id := range []string{"zip", "full", "json"} {
				if code, b := download(id); code != http.StatusInternalServerError || !strings.Contains(b, "export failed: "+c.why) {
					t.Errorf("%s: %d, want a refusal: %s", id, code, c.why)
				}
			}
			for _, id := range []string{"csv", "sarif"} {
				if code, b := download(id); (code != http.StatusOK) != c.inData || c.inData && !strings.Contains(b, c.why) {
					t.Errorf("%s: %d", id, code)
				}
			}
			sent := e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"confluence"}, "finding": both}, nil))
			if !strings.Contains(sent, c.why) {
				t.Errorf("the destination does not say %q", c.why)
			}
			if st := e.status(t); st != "complete" {
				t.Errorf("the finding is %s after a file that was not made", st)
			}
			rec := e.do(t, "alice", "GET", "/e/acme/export/preview?"+url.Values{"finding": both}.Encode(), nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("the preview: %d", rec.Code)
			}
			wantAll(t, "the preview", rec.Body.String(), `<div class="errslot"><p class="error" role="alert" title="`+c.why+`">`+c.why+`</p></div>`, `class="paper preview-doc"`)
		})
	}
}

// The slot is there without a word when every part is read, and an order that
// is not read is nothing to a report of one finding.
func TestPreviewLacksNothing(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	const empty = `<div class="errslot"></div>`
	wantAll(t, "the preview", e.do(t, "alice", "GET", coveragePreview, nil, nil).Body.String(), empty)
	e.writeOrder(t, "findings: F-001\n")
	wantAll(t, "the preview of one finding", e.do(t, "alice", "GET", coveragePreview, nil, nil).Body.String(), empty)
}
