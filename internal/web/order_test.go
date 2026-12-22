package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

func (e *env) orderFile() string {
	return filepath.Join(e.dir, "engagements", "acme", "report", "order.yaml")
}

// writeOrder writes the order file as somebody on the server could.
func (e *env) writeOrder(t *testing.T, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.orderFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.orderFile(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The preview has its findings and its contents in the team's order. A file
// that does not parse gives the severity order, with one log line for each
// report made of several findings.
func TestExportOrder(t *testing.T) {
	const line = "export: the order of the findings is not read"
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	toc := func(want ...string) {
		t.Helper()
		rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir+"&finding="+f2, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("preview: %d", rec.Code)
		}
		var got []string
		for _, m := range regexp.MustCompile(`href="#rp-(F-\d+)"`).FindAllStringSubmatch(rec.Body.String(), -1) {
			got = append(got, m[1])
		}
		if !slices.Equal(got, slices.Repeat(want, 2)) { // the page's and the report's own
			t.Errorf("contents %v, want %v twice", got, want)
		}
	}
	toc("F-001", "F-002")
	_, base, _ := e.srv.Store.ReportOrder("acme")
	if err := e.srv.Store.SetReportOrder("acme", []string{"F-002", "F-001"}, base, wAlice); err != nil {
		t.Fatal(err)
	}
	toc("F-002", "F-001")
	if n := len(e.log.With(line)); n != 0 {
		t.Errorf("an order that is read is logged:\n%s", e.log.Text())
	}

	e.writeOrder(t, "findings: F-001\n")
	toc("F-001", "F-002")
	for i, dirs := range [][]string{{fdir, f2}, {fdir}} { // of one finding there is no order
		if rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"zip"}, "finding": dirs}, nil); rec.Code != http.StatusOK {
			t.Fatalf("ZIP: %d", rec.Code)
		}
		if recs := e.log.With(line); len(recs) != 2 || recs[1].Str("eng") != "acme" || recs[1].Str("err") != "findings is not a list" {
			t.Errorf("after ZIP %d:\n%s", i+1, e.log.Text())
		}
	}
}

// What is sent as the report is never in another order than the team's.
func TestIssueRefusedWithoutItsOrder(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.writeOrder(t, "findings: F-001\n")
	_, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "the order of the findings cannot be read", false)
	if got := jobOutcome(err); got != "refused" {
		t.Errorf("the log says %s", got)
	}
	if err := os.Remove(e.orderFile()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir); err != nil {
		t.Errorf("without the file: %v", err)
	}
	if strings.Contains(e.log.Text(), "findings is not a list") {
		t.Errorf("one finding has no order to log:\n%s", e.log.Text())
	}
}
