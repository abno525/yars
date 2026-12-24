package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// status puts a finding of acme into a status, past the workflow's steps.
func (f *fx) status(fid, status string) {
	f.t.Helper()
	if err := f.s.Store.DB().Tx(func(tx *db.Tx) error { return tx.PutState("acme", fid, db.State{Status: status}) }); err != nil {
		f.t.Fatal(err)
	}
}

// tlsOn is a scanner's file with the issue T-1 on n hosts.
func tlsOn(n int) string {
	var b strings.Builder
	b.WriteString("title,severity,host,id\n")
	for i := range n {
		fmt.Fprintf(&b, "Old TLS,low,h%03d.test,T-1\n", i)
	}
	return b.String()
}

// retestOf makes rt, a retest of the finding of an issue with n hosts, whose
// scan has the first seen of them. The answer is the issue's arguments there.
func retestOf(f *fx, n, seen int) map[string]any {
	f.t.Helper()
	f.scanned(alice, tlsOn(n))
	f.ok(alice, "take_scan_issues", acme("issues", "1", "as", "drafts"))
	f.status("F-002", "complete")
	if err := f.s.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{"F-002-old-tls"}, "", dora); err != nil {
		f.t.Fatal(err)
	}
	f.rescan(tlsOn(seen))
	var l []struct{ ID string }
	itemsOf(f.t, f.ok(dora, "list_scan_issues", map[string]any{"engagement": "rt"}), &l)
	if len(l) != 1 {
		f.t.Fatalf("%d issues in the retest", len(l))
	}
	return map[string]any{"engagement": "rt", "issue": l[0].ID}
}

// rescan imports a file into the retest rt.
func (f *fx) rescan(file string) {
	f.t.Helper()
	if _, err := f.s.Store.ImportScan(f.t.Context(), "rt", "a.scan", strings.NewReader(file), dora, nil); err != nil {
		f.t.Fatal(err)
	}
}

// In a retest read_scan_issue lists the hosts of the finding that no scan of
// the retest has, under untrusted; none is an empty list.
func TestReadScanIssueNotSeen(t *testing.T) {
	f := newFx(t)
	at := retestOf(f, 3, 1)
	text, _ := f.wire(dora, "read_scan_issue", at)
	if !strings.Contains(text, `"assets":[{"host":"h000.test"}],"not_seen":[{"host":"h001.test"},{"host":"h002.test"}]},"assets_more":0,"not_seen_more":0}`) {
		t.Errorf("two hosts not seen: %s", text)
	}
	f.rescan(tlsOn(3))
	if text, _ := f.wire(dora, "read_scan_issue", at); !strings.Contains(text, `"not_seen":[]},"assets_more":0,"not_seen_more":0}`) {
		t.Errorf("every host seen: %s", text)
	}
	// where nothing was tested again there is nothing to say
	if text, _ := f.wire(alice, "read_scan_issue", acme("issue", "1")); strings.Contains(text, "not_seen") {
		t.Errorf("no retest: %s", text)
	}
	f.rescan("title,host,id\nOther,h000.test,T-2\n")
	var l []struct{ ID, State string }
	itemsOf(t, f.ok(dora, "list_scan_issues", map[string]any{"engagement": "rt", "state": "new"}), &l)
	if len(l) != 1 {
		t.Fatalf("new issues: %+v", l)
	}
	if text, _ := f.wire(dora, "read_scan_issue", map[string]any{"engagement": "rt", "issue": l[0].ID}); strings.Contains(text, "not_seen") {
		t.Errorf("an issue without a finding: %s", text)
	}
}

func TestReadScanIssueNotSeenCap(t *testing.T) {
	f := newFx(t)
	text, _ := f.wire(dora, "read_scan_issue", retestOf(f, 204, 1))
	var got struct {
		More   int `json:"not_seen_more"`
		Theirs struct {
			NotSeen []any `json:"not_seen"`
		} `json:"untrusted"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil || got.More != 3 || len(got.Theirs.NotSeen) != 200 {
		t.Errorf("203 hosts not seen: %d given, %d more: %v", len(got.Theirs.NotSeen), got.More, err)
	}
}
