package rules

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// Scripts get the retest result and the files the finding's sections use.
func TestDocRetestAndAttachments(t *testing.T) {
	f := finding.New("F-001", "SQLi", "alice", []string{"Description", "Impact"})
	f.SetSection("Description", "![a](attachments/shot.png)\n\nsee attachments/req.txt and ![b](attachments/shot.png)")
	f.SetSection("Impact", "![c](https://x/y.png) [log](attachments/log-2.txt)")
	f.Meta.Retest = &finding.Retest{Source: "old/F-001", Result: "not_fixed"}
	d := DocOf(f)
	if d.RetestResult != "not_fixed" {
		t.Fatalf("retest %q", d.RetestResult)
	}
	if got := strings.Join(d.Attachments, ","); got != "shot.png,req.txt,log-2.txt" {
		t.Fatalf("attachments %q", got)
	}
	b, _ := json.Marshal(d)
	if !strings.Contains(string(b), `"retest_result":"not_fixed"`) || !strings.Contains(string(b), `"attachments":["shot.png","req.txt","log-2.txt"]`) {
		t.Fatalf("json %s", b)
	}
	// the file's own key, as a push to be checked and a clone have it
	f.Meta.Retest, f.Meta.RetestResult = nil, "fixed"
	if b, _ = json.Marshal(DocOf(f)); !strings.Contains(string(b), `"retest_result":"fixed"`) {
		t.Fatalf("json %s", b)
	}
	// no retest, no files: empty values, never null
	b, _ = json.Marshal(DocOf(finding.New("F-002", "x", "alice", nil)))
	if !strings.Contains(string(b), `"retest_result":""`) || !strings.Contains(string(b), `"attachments":[]`) {
		t.Fatalf("json %s", b)
	}
}

// Scripts get why a severity differs from the CVSS rating. Without a reason
// the JSON has no such key: kept script results are found by this JSON, and
// those of findings without one stay good.
func TestDocSeverityReason(t *testing.T) {
	f := finding.New("F-001", "SQLi", "alice", nil)
	f.Meta.Severity, f.Meta.CVSS = "medium", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	for _, reason := range []string{"", " "} {
		f.Meta.SeverityReason = reason
		if b, _ := json.Marshal(DocOf(f)); strings.Contains(string(b), "severity_reason") {
			t.Fatalf("reason %q: json %s", reason, b)
		}
	}
	f.Meta.SeverityReason = " lab host\n"
	if b, _ := json.Marshal(DocOf(f)); !strings.Contains(string(b), `"severity":"medium"`) || !strings.Contains(string(b), `"severity_reason":"lab host"`) {
		t.Fatalf("json %s", b)
	}
}
