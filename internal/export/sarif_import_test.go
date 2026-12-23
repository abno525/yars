package export

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/scan"
)

// The SARIF file YARS writes, read by its scan import, gives its findings back
// as issues: title, severity, score, assets, references and texts.
func TestSARIFComesBack(t *testing.T) {
	in := input(t)
	low, high, rt := in.Findings[0], in.Findings[1], in.Findings[2]
	high.Meta.Assets = []finding.Asset{{Host: "app.example", Port: "443"}, {URL: "https://app.example/login?a=1&b=2"}, {Host: "api.example", URL: "https://api.example/"},
		{URL: "https://x.example/", Port: "8443"}, {Host: "10.0.0.5"}, {URL: "https://<tenant>.example/x"}}
	high.Meta.References = finding.NewReferences("CWE-89", "A03:2021", "CVE-2024-3094")
	low.Meta.CVSS, low.Meta.Severity, low.Meta.SeverityReason = high.Meta.CVSS, "critical", "every customer"
	gone := mk(t, "F-004", "Fixed one", "high", "complete", nil)
	gone.Meta.Retest = &finding.Retest{Source: "old/F-004-fixed-one", Result: "fixed"}
	info := mk(t, "F-005", "A note", "info", "complete", map[string]string{"Remediation": "Do *this*.", "Steps to Reproduce": "1. Open it\n2. Look", "References": "https://docs.example/a"})
	accepted := mk(t, "F-006", "Accepted", "medium", "complete", nil)
	accepted.Meta.Retest = &finding.Retest{Source: "old/F-006-accepted", Result: "risk_accepted"}
	open := mk(t, "F-007", "Not looked at", "high", "complete", nil)
	open.Meta.Retest = &finding.Retest{Source: "old/F-007-not-looked-at"}
	in.Findings = append(in.Findings, gone, info, accepted, open)

	res, err := scan.Read(context.Background(), bytes.NewReader(dataOf(t, "sarif", in).Data))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]scan.Issue{}
	for _, is := range res.Issues {
		got[is.Key] = is
	}
	want := map[string]scan.Issue{
		"F-001": {Key: "F-001", Title: "SQL injection", Severity: "high", Score: "7.4",
			Description: "Login form.\n\n\\### Detail\n\n\\`\\`\\` id=1' \\`\\`\\`\n\nImpact:\n\nDB read | all rows.",
			Refs:        "- CVE-2024-3094\n- CWE-89\n- A03:2021", Assets: high.Meta.Assets},
		"F-002": {Key: "F-002", Title: "Missing HSTS", Severity: "critical", Description: "Impact:\n\nDowngrade."},
		"F-003": {Key: "F-003", Title: rt.Meta.Title, Severity: "medium"},
		// F-004 is fixed: there is no problem to report
		"F-005": {Key: "F-005", Title: "A note", Severity: "info", Solution: "Do \\*this\\*.", Evidence: "```\n1. Open it\n2. Look\n```", Refs: "- https://docs.example/a"},
		"F-006": {Key: "F-006", Title: "Accepted", Severity: "medium"},
		"F-007": {Key: "F-007", Title: "Not looked at", Severity: "high"},
	}
	if res.Tool != "sarif:YARS" || res.Assets != len(high.Meta.Assets) || len(res.Issues) != len(want) {
		t.Errorf("tool %s, %d assets, %d issues", res.Tool, res.Assets, len(res.Issues))
	}
	for id, w := range want {
		w.Key = "acme/" + id // the finding of another engagement is another issue
		if !reflect.DeepEqual(got[w.Key], w) {
			t.Errorf("%s:\n got %+v\nwant %+v", id, got[w.Key], w)
		}
	}
}
