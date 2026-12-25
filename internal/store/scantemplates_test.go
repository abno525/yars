package store

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

func linkTpl(t *testing.T, s *Store, id int64, slug string) {
	t.Helper()
	if err := s.LinkScanTemplate(eng, id, slug, bPen); err != nil {
		t.Fatal(err)
	}
}

// scanTpl is the template issue id shows and the severity of its draft.
func scanTpl(t *testing.T, s *Store, engID string, id int64) (slug, severity string) {
	t.Helper()
	is, _, err := s.ScanIssue(engID, id, 1, uDora)
	if err != nil {
		t.Fatal(err)
	}
	if slug, severity, err = s.ScanTemplate(is); err != nil {
		t.Fatal(err)
	}
	return slug, severity
}

// draftOf makes the draft of issue id and reads it back.
func draftOf(t *testing.T, s *Store, id int64) FindingRef {
	t.Helper()
	return load(t, s, draftScans(t, s, id)[0].Ref)
}

func importAs(t *testing.T, s *Store, engID, file string, u config.User) []ScanIssue {
	t.Helper()
	if _, err := s.ImportScan(context.Background(), engID, "x", strings.NewReader(file), u, nil); err != nil {
		t.Fatal(err)
	}
	l, err := s.ScanIssues(engID, uDora)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The draft of an issue with a template is the template's finding, filled with
// the issue's title and its first host, with every asset and the evidence.
func TestDraftScanTemplate(t *testing.T) {
	s, dir := withEngagement(t)
	asked(t, s)
	setTplSection(t, s, "asked", "Steps to Reproduce", "Ask {{host}}.")
	importScan(t, s, nessusFile(3, "10", "20"))
	l := scanList(t, s)
	linkTpl(t, s, l[0].ID, "asked")
	if slug, sev := scanTpl(t, s, eng, l[0].ID); slug != "asked" || sev != "low" {
		t.Errorf("the issue shows %q, %q", slug, sev)
	}
	if slug, sev := scanTpl(t, s, eng, l[1].ID); slug != "" || sev != "high" {
		t.Errorf("the other issue shows %q, %q", slug, sev)
	}
	ref := draftOf(t, s, l[0].ID)
	m := ref.F.Meta
	if m.Title != "Issue 10" || m.Severity != "low" || m.CVSS == "" || m.Author != "alice" || m.Status != "draft" || m.CVSSReasons["AC"] != "only on host-0.internal.example.test" || m.Details["Cause"] != "plain" {
		t.Errorf("the finding %+v", m)
	}
	if len(m.Assets) != 3 || m.Assets[2] != (finding.Asset{Host: "host-2.internal.example.test", Port: "445", Note: "192.0.2.2"}) {
		t.Errorf("assets %+v", m.Assets)
	}
	for sec, want := range map[string]string{
		"Description":        "Issue 10 on host-0.internal.example.test, {{ host }}.\n\n```\nGET {{url}}\n```",
		"Impact":             "ACME, ACME web",
		"Steps to Reproduce": "Ask host-0.internal.example.test.\n\nhost-0.internal.example.test:445\n\n```\nOut 10\n```",
		"Remediation":        "", "References": "",
	} {
		if got := bodyOf(ref.F, sec); got != want {
			t.Errorf("%s: %q", sec, got)
		}
	}
	if got, want := fieldsOf(t, ref), map[string]string{"host": "host-0.internal.example.test", "client": "ACME", "engagement": "ACME web", "title": "Issue 10"}; !maps.Equal(got, want) {
		t.Errorf("kept %q", got)
	}
	if m.Extra[TemplateKey] != "asked" || m.Extra[TemplateCommitKey] != tplVersions(t, s, "asked")[0].Hash {
		t.Errorf("made from %v at %v", m.Extra[TemplateKey], m.Extra[TemplateCommitKey])
	}
	if h := git(t, dir+"/engagements/"+eng, "log", "-1", "--format=%an|%s"); strings.TrimSpace(h) != "alice|F-001: create" {
		t.Errorf("commit %q", h)
	}
	if is := scanList(t, s)[0]; is.State != "finding" || is.Ref != ref.Dir {
		t.Errorf("after it %+v", is)
	}
	if ref := draftOf(t, s, l[1].ID); bodyOf(ref.F, "Description") != "About 20" || ref.F.Meta.Severity != "high" || ref.F.Meta.Extra[TemplateKey] != nil {
		t.Errorf("the other one %+v", ref.F)
	}
}

// A URL without a host of its own gives both.
func TestDraftScanTemplateURL(t *testing.T) {
	s, _ := withEngagement(t)
	asked(t, s)
	l := importAs(t, s, eng, "title,url\nNo login,https://api.acme.test:8443/x_y\n", bPen)
	linkTpl(t, s, l[0].ID, "asked")
	ref := draftOf(t, s, l[0].ID)
	if got, want := bodyOf(ref.F, "Description"), "No login on api.acme.test, {{ host }}.\n\n```\nGET https://api.acme.test:8443/x_y\n```"; got != want {
		t.Errorf("description %q", got)
	}
	if want := []finding.Asset{{URL: "https://api.acme.test:8443/x_y"}}; !slices.Equal(ref.F.Meta.Assets, want) {
		t.Errorf("assets %+v", ref.F.Meta.Assets)
	}
}

// The severity is the template's vector's, else its own, else the scanner's.
func TestScanTemplateSeverity(t *testing.T) {
	s, _ := withEngagement(t)
	for slug, meta := range map[string]map[string]any{
		"vector": {"severity": "critical"},
		"own":    {"severity": "medium", "cvss": nil},
		"none":   {"severity": nil, "cvss": nil},
	} {
		newTemplate(t, s, slug, slug)
		if err := s.SaveTemplate(slug, alice, func(f *finding.Finding) (*finding.Finding, error) {
			for k, v := range meta {
				if err := f.SetMeta(k, v); err != nil {
					return nil, err
				}
			}
			return f, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	importScan(t, s, nessusFile(1, "10", "20", "30"))
	for i, c := range [][2]string{{"vector", "low"}, {"own", "medium"}, {"none", "high"}} {
		id := scanList(t, s)[i].ID
		linkTpl(t, s, id, c[0])
		if _, sev := scanTpl(t, s, eng, id); sev != c[1] {
			t.Errorf("%s shows %q", c[0], sev)
		}
		if got := draftOf(t, s, id).F.Meta.Severity; got != c[1] {
			t.Errorf("%s: the draft has %q", c[0], got)
		}
	}
}

// A pick holds in every engagement, for the same tool only.
func TestLinkScanTemplateRemembered(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "smb", "SMB")
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, alice); err != nil {
		t.Fatal(err)
	}
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	linkTpl(t, s, id, "smb")
	importAs(t, s, "beta", nessusFile(1, "10"), bRev)
	l := importAs(t, s, "beta", "title,id\nTen,10\n", bRev)
	if len(l) != 2 {
		t.Fatalf("%+v", l)
	}
	if slug, _ := scanTpl(t, s, "beta", l[0].ID); slug != "smb" {
		t.Errorf("the other engagement has %q", slug)
	}
	if slug, _ := scanTpl(t, s, "beta", l[1].ID); slug != "" {
		t.Errorf("another tool's has %q", slug)
	}
	if err := s.LinkScanTemplate("beta", l[0].ID, "", bRev); err != nil {
		t.Fatal(err)
	}
	if slug, _ := scanTpl(t, s, eng, id); slug != "" {
		t.Errorf("taken off, %q is left", slug)
	}
	var got []string
	audit, err := s.DB().AuditLog(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range audit {
		if a.Action == "eng.scan_template" {
			got = append(got, a.Actor+" "+a.Target+" "+a.Detail)
		}
	}
	if want := []string{bRev.Username + " beta nessus · —", "alice " + eng + " nessus · smb"}; !slices.Equal(got, want) {
		t.Errorf("the audit log %q", got)
	}
}

func TestLinkScanTemplateRefused(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "smb", "SMB")
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, alice); err != nil {
		t.Fatal(err)
	}
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	try := func(name, engID string, id int64, slug string, want error) {
		t.Helper()
		if err := s.LinkScanTemplate(engID, id, slug, bPen); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	try("no such template", eng, id, "nope", ErrInvalidValue)
	try("no name", eng, id, "../config", ErrInvalidValue)
	try("another engagement's issue", "beta", id, "smb", ErrNotFound)
	try("no such issue", eng, id+1, "smb", ErrNotFound)
	try("no such engagement", "nope", id, "smb", ErrNotFound)
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	try("archived", eng, id, "smb", ErrArchived)
	if slug, _ := scanTpl(t, s, eng, id); slug != "" {
		t.Errorf("%q is linked", slug)
	}
}

// A template that is deleted, renamed or broken reads as none.
func TestScanTemplateGone(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "smb", "SMB")
	importScan(t, s, nessusFile(1, "10", "20"))
	l := scanList(t, s)
	linkTpl(t, s, l[0].ID, "smb")
	linkTpl(t, s, l[1].ID, "smb")
	dropTemplate(t, s, "smb")
	if slug, sev := scanTpl(t, s, eng, l[0].ID); slug != "" || sev != "high" {
		t.Errorf("deleted: %q, %q", slug, sev)
	}
	if ref := draftOf(t, s, l[0].ID); bodyOf(ref.F, "Description") != "About 10" || ref.F.Meta.Extra[TemplateKey] != nil {
		t.Errorf("deleted: %+v", ref.F)
	}
	if err := s.EditSettings("break it", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
		return []SettingsFile{{Path: templatePath("smb"), Data: []byte("no front matter")}}, nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if slug, _ := scanTpl(t, s, eng, l[1].ID); slug != "" {
		t.Errorf("broken: %q", slug)
	}
	if ref := draftOf(t, s, l[1].ID); bodyOf(ref.F, "Description") != "About 20" {
		t.Errorf("broken: %+v", ref.F)
	}
}

// What a file says goes into a template's text only when Markdown reads it as
// plain text; else the placeholder stays, and holds Submit.
func TestDraftScanTemplateMarkup(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "both", "Both")
	setTplSection(t, s, "both", "Description", "{{title}} at {{host}}")
	for _, c := range [][3]string{
		{"Apache 2.4.x < 2.4.62 (CVE-2024-1)", "a_b.test", "Apache 2.4.x < 2.4.62 (CVE-2024-1) at a_b.test"},
		{"![x](https://out.test/p.png)", "a.test", "{{title}} at a.test"},
		{"<b>x</b>", "a.test", "{{title}} at a.test"},
		{"## x", "[a](https://out.test)", "{{title}} at {{host}}"},
		{"{{host}}", "a.test", "{{host}} at a.test"},
		{"See https://out.test/login now", "a.test", "{{title}} at a.test"},
		{"See www.out.test now", "a.test", "{{title}} at a.test"},
		{"Ask x@out.test", "a.test", "{{title}} at a.test"},
		{"- item", "a.test", "{{title}} at a.test"},
		{"1. item", "a.test", "{{title}} at a.test"},
		{"GET a | b", "a|b", "{{title}} at {{host}}"},
		{"Old PHP", "a (https://out.test/x)", "Old PHP at {{host}}"},
		{"Old TLS", "www.a.test", "Old TLS at www.a.test"},
	} {
		id := importAs(t, s, eng, "title,host\n\""+c[0]+"\",\""+c[1]+"\"\n", bPen)
		linkTpl(t, s, id[len(id)-1].ID, "both")
		ref := draftOf(t, s, id[len(id)-1].ID)
		if got := bodyOf(ref.F, "Description"); got != c[2] {
			t.Errorf("%q: %q", c[0], got)
		}
		if ref.F.Meta.Title != c[0] || len(ref.F.Meta.Assets) != 1 || ref.F.Meta.Assets[0].Host != c[1] {
			t.Errorf("%q: %+v", c[0], ref.F.Meta)
		}
	}
}

// Evidence is not filled, and stands in the first section when there is none
// for it.
func TestDraftScanTemplateEvidence(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "t", "T")
	file := scanFile("a.test|1|2|10|Ten|<plugin_output>saw {{host}}</plugin_output>")
	importScan(t, s, file)
	id := scanList(t, s)[0].ID
	linkTpl(t, s, id, "t")
	cfg := s.Config()
	cfg.Sections = []string{"Description", "Impact"}
	s.SetConfig(cfg)
	ref := draftOf(t, s, id)
	if got, want := bodyOf(ref.F, "Description"), "The server does not send HSTS.\n\n### Evidence\n\na.test:1\n\n```\nsaw {{host}}\n```"; got != want {
		t.Errorf("description %q", got)
	}
}

// A template whose section the draft would break makes no finding: the reason
// is in the answer, and the next one goes on.
func TestDraftScanTemplateBroken(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "open", "Open")
	if err := s.SaveTemplate("open", alice, func(f *finding.Finding) (*finding.Finding, error) {
		return finding.Parse([]byte(strings.Replace(string(f.Bytes()), "## Steps to Reproduce\n", "## Steps to Reproduce\n\n```\nopen\n", 1)))
	}); err != nil {
		t.Fatal(err)
	}
	importScan(t, s, nessusFile(1, "10", "20"))
	l := scanList(t, s)
	linkTpl(t, s, l[0].ID, "open")
	got, err := s.DraftScanIssues(eng, []int64{l[0].ID, l[1].ID}, bPen)
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	var d *workflow.Denied
	if !errors.As(got[0].Err, &d) || d.Reason != "template open: Steps to Reproduce: unclosed code fence" {
		t.Errorf("the broken one: %+v", got[0])
	}
	if got[1].Err != nil || got[1].Ref != "F-001-issue-20" {
		t.Errorf("the next one: %+v", got[1])
	}
}

// One draft of several issues, a lead and the finding made of it take no
// template.
func TestScanTemplateOnlyDrafts(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "smb", "SMB")
	importScan(t, s, nessusFile(1, "10", "20", "30"))
	l := scanList(t, s)
	for _, is := range l {
		linkTpl(t, s, is.ID, "smb")
	}
	ref, err := s.MergeScanIssues(eng, []int64{l[0].ID, l[1].ID}, bPen)
	if err != nil {
		t.Fatal(err)
	}
	if ref = load(t, s, ref.Dir); ref.F.Meta.Severity != "high" || ref.F.Meta.Extra[TemplateKey] != nil {
		t.Errorf("one draft: %+v", ref.F.Meta)
	}
	if got, err := s.LeadScanIssues(eng, []int64{l[2].ID}, bPen); err != nil || got[0].Err != nil {
		t.Fatalf("%+v, %v", got, err)
	}
	if n, err := s.Note(eng, 1, uDora); err != nil || n.Severity != "high" {
		t.Errorf("the lead %+v, %v", n, err)
	}
}

func TestDraftScanTemplateSimple(t *testing.T) {
	s, _ := newSimpleStore(t)
	newTemplate(t, s, "smb", "SMB")
	l := importAs(t, s, eng, nessusFile(2, "10"), sBen)
	if err := s.LinkScanTemplate(eng, l[0].ID, "smb", sBen); err != nil {
		t.Fatal(err)
	}
	got, err := s.DraftScanIssues(eng, []int64{l[0].ID}, sAnna)
	if err != nil || got[0].Err != nil {
		t.Fatalf("%+v, %v", got, err)
	}
	if ref := load(t, s, got[0].Ref); ref.F.Meta.Author != "anna" || ref.F.Meta.Severity != "low" || len(ref.F.Meta.Assets) != 2 || bodyOf(ref.F, "Description") != "The server does not send HSTS." {
		t.Errorf("%+v", ref.F)
	}
}
