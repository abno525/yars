package mcp

import (
	"errors"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
)

// Two CVSS 4.0 vectors. The server of the tests scores in 3.1.
const (
	vec40a = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	vec40b = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
)

// The CVSS fields of a finding are those of its vector's version: the reasons
// it takes, their bases, and the vector that may replace it.
func TestMCPCVSSVersion(t *testing.T) {
	f := newFx(t)
	was := f.s.Store.Config()
	c := was
	c.CVSS.Version, c.CVSS.Standard = "4.0", nil
	f.s.Store.SetConfig(c)
	f.ok(alice, "set_field", f001("field", "cvss", "value", vec40a))
	f.s.Store.SetConfig(was)

	refused := func(what string, args map[string]any, want string) {
		t.Helper()
		out, isErr := f.call(alice, "set_field", args)
		if !isErr || object(t, what, out)["code"] != "invalid" || !strings.HasSuffix(message(t, out), want) {
			t.Errorf("%s: %s, want %q", what, out, want)
		}
	}
	bases, _ := object(t, "read_finding", f.ok(alice, "read_finding", f001()))["field_bases"].(map[string]any)
	if bases["cvss_reason.VC"] == nil || bases["cvss_reason.C"] != nil {
		t.Errorf("field_bases %v", bases)
	}
	f.ok(alice, "set_field", f001("field", "cvss_reason.VC", "value", "reads every table"))
	refused("a metric of 3.1", f001("field", "cvss_reason.C", "value", "x"), "C is not a CVSS 4.0 base metric (AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA)")
	f.ok(alice, "set_field", f001("field", "cvss", "value", vec40b))
	if ref, _ := f.s.Store.Finding("acme", "001"); ref.F.Meta.CVSS != vec40b || ref.F.Meta.Severity != cvss.Derive(vec40b, "") {
		t.Errorf("stored %q, %s", ref.F.Meta.CVSS, ref.F.Meta.Severity)
	}
	f.ok(alice, "set_field", f001("field", "cvss", "value", vec98))
	refused("a metric of 4.0", f001("field", "cvss_reason.VC", "value", "x"), "VC is not a CVSS 3.1 base metric (AV, AC, PR, UI, S, C, I, A)")
	const other = "CVSS vector " + vec40a + ": this server scores in CVSS 3.1"
	refused("back to 4.0", f001("field", "cvss", "value", vec40a), other)
	f.ok(alice, "set_field", f001("field", "cvss", "value", ""))
	refused("4.0 without a vector", f001("field", "cvss", "value", vec40a), other)
	refused("a reason without a vector", f001("field", "cvss_reason.VC", "value", "x"), "set a CVSS vector first")
}

// A template's severity is the one a finding made from it gets, also where
// its file has another beside the vector.
func TestMCPTemplateSeverity(t *testing.T) {
	f := newFx(t)
	err := f.s.Store.SaveTemplate("sqli", gitrepo.Author{Name: "dora", Email: "dora@yars.local"}, func(*finding.Finding) (*finding.Finding, error) {
		nf := f.s.Store.NewTemplate("SQL injection")
		return nf, errors.Join(nf.SetMeta("severity", "low"), nf.SetMeta("cvss", vec98))
	})
	if err != nil {
		t.Fatal(err)
	}
	for tool, args := range map[string]map[string]any{"list_templates": nil, "read_template": {"template": "sqli"}} {
		if out := f.ok(alice, tool, args); !strings.Contains(out, `"severity":"critical"`) {
			t.Errorf("%s: %s", tool, out)
		}
	}
}
