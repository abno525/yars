package export

import (
	"regexp"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// The table has each key once, in a form a YAML file takes without quotes,
// with its English text.
func TestWordKeys(t *testing.T) {
	form := regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9]+)*$`)
	seen := map[Word]bool{}
	for _, k := range Keys() {
		if seen[k.Key] || !form.MatchString(string(k.Key)) || k.English == "" {
			t.Errorf("the key %q, in English %q, there before: %v", k.Key, k.English, seen[k.Key])
		}
		seen[k.Key] = true
	}
	// those made from other tables
	for k, want := range map[Word]string{"severity.critical": "critical", "retest.notfixed": "Not fixed", "cvss.av": "Attack Vector", "cvss.s.c": "Changed", "cvss.a.h": "High"} {
		if got := Words(nil).text(k); got != want {
			t.Errorf("%s is %q, want %q", k, got, want)
		}
	}
	Keys()[0].English = "changed"
	if Keys()[0].English != "Penetration test report" {
		t.Error("a caller can change the table")
	}
}

// A word a language does not have, and every word without a language, is
// English.
func TestWordsFallBack(t *testing.T) {
	w := Words{wSummary: "‹1›", wScope: ""}
	for _, c := range []struct {
		w    Words
		k    Word
		want string
	}{{nil, wSummary, "Executive summary"}, {w, wSummary, "‹1›"}, {w, wScope, "Scope and overview"}, {w, wFindings, "Findings"}} {
		if got := c.w.text(c.k); got != c.want {
			t.Errorf("%v: %s is %q, want %q", c.w, c.k, got, c.want)
		}
	}
	if m := w.Missing(); len(m) != len(Keys())-1 || slices.Contains(m, wSummary) || !slices.Contains(m, wScope) || m[0] != wPentest {
		t.Errorf("missing: %v", m)
	}
	if got := w.severity("own"); got != "own" {
		t.Errorf("a severity of the team's own is %q", got)
	}
}

// wordInputs are reports that print every fixed word between them: a draft
// version of a pentest and a final one of a retest, a finding for each result
// of a retest, and vectors that have every value of every metric. Each text of
// the team's own is in ‹ and ›, and holds a digit.
func wordInputs(t *testing.T) []Input {
	t.Helper()
	cfg := config.Default()
	cfg.Severities = append(append([]string{}, cfg.Severities...), "‹own 1›")
	cfg.Sections, cfg.DetailsRows = []string{"‹section 1›"}, []string{"‹row 1›", "‹row 2›"}
	reasons := map[string]string{}
	for _, k := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		reasons[k] = "‹reason 1›"
	}
	var fs []*finding.Finding
	for i, c := range []struct{ id, vector, sev, reason string }{
		{"‹1›", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "", ""}, // critical
		{"‹2›", "CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L", "", ""},
		{"‹3›", "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:N", "high", "‹reason 2›"}, // info
		{"‹4›", "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "", ""},
		{"‹5›", "", "‹own 1›", ""},
	} {
		f := finding.New(c.id, "‹title 1›", "‹author 1›", cfg.Sections)
		f.SetSection("‹section 1›", "‹text 1›\n\n![‹picture 1›](attachments/gone.png)")
		f.SetMeta("status", "complete")
		f.SetMeta("severity", c.sev)
		if c.vector != "" {
			f.SetMeta("cvss", c.vector)
			f.SetMeta("cvss_reasons", reasons)
		}
		if c.reason != "" {
			f.SetMeta("severity_reason", c.reason)
		}
		f.SetMeta("details", map[string]string{"‹row 1›": "‹value 1›", "‹row 2›": "‹value 2›"})
		if i < 4 {
			f.Meta.Retest = &finding.Retest{Source: "old/1", Result: []string{"fixed", "not_fixed", "partially_fixed", ""}[i]}
		}
		fs = append(fs, f)
	}
	pentest := Input{
		Engagement: store.Engagement{ID: "acme", Name: "‹name 1›", Client: "‹client 1›", Type: "pentest", Start: "2026-11-04", End: "2026-11-07", Risk: "high"},
		Findings:   fs, Cfg: cfg,
		Brand: Brand{ID: "acme", Name: "‹brand 1›", Cover: "#102A43", Accent: "#F2C230", Classification: "‹class 1›"},
		Issue: &Issue{Version: "0.2", Status: store.IssueDraft, Rows: []IssueRow{
			{Version: "0.1", Status: store.IssueFinal, Date: "2026-11-10", Author: "‹author 1›", Change: "‹change 1›"},
			{Version: "0.2", Status: store.IssueDraft, Date: "2026-11-12", Author: "‹author 2›", Change: "‹change 2›"},
		}},
		Report: []ReportText{{Name: "‹summary 1›", Body: "‹text 2›"}, {Name: "‹scope 1›", Body: "‹text 3›\n\n![‹picture 2›](attachments/gone.png)"},
			{Name: "‹tools 1›", Body: "‹text 4›", Appendix: true}, {Name: "‹hosts 1›", Body: "‹text 5›", Appendix: true}},
	}
	retest := pentest
	retest.Engagement.Type = "retest"
	issue := *pentest.Issue
	issue.Version, issue.Status = "1.0", store.IssueFinal
	retest.Issue = &issue
	return []Input{pentest, retest}
}
