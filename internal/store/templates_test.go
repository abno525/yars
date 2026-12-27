package store

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

func TestTemplatesSaveListGetDelete(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "missing-hsts", "Missing HSTS header")
	if got := mainLast(t, dir, "%an|%s"); got != "alice|templates: save missing-hsts" {
		t.Fatalf("commit %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, ".yars", "templates", "missing-hsts.md")); err != nil {
		t.Fatal(err)
	}
	ts, err := s.Templates()
	if err != nil || len(ts) != 1 || ts[0].Slug != "missing-hsts" || ts[0].F.Meta.Title != "Missing HSTS header" || ts[0].F.Meta.Severity != "low" {
		t.Fatalf("list %+v %v", ts, err)
	}
	tp, err := s.Template("missing-hsts")
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := tp.F.Section("Description"); !strings.Contains(body, "HSTS") {
		t.Fatalf("section %q", body)
	}
	for _, bad := range []string{"../x", ".hidden", "a/b", ""} {
		if _, err := s.Template(bad); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", bad, err)
		}
		if err := s.SaveTemplate(bad, alice, func(*finding.Finding) (*finding.Finding, error) { return s.NewTemplate("x"), nil }); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("save %q: %v", bad, err)
		}
	}
	if err := s.DeleteTemplate("missing-hsts", alice); err != nil {
		t.Fatal(err)
	}
	if ts, _ := s.Templates(); len(ts) != 0 {
		t.Fatalf("after delete %+v", ts)
	}
	if err := s.DeleteTemplate("missing-hsts", alice); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

// A new template has the name of its title, with a number behind it while that
// is taken, and its title follows the rule of a finding's.
func TestCreateTemplate(t *testing.T) {
	s, dir := withEngagement(t)
	odd := filepath.Join(dir, ".yars", "templates", "odd.md")
	if err := errors.Join(os.MkdirAll(filepath.Dir(odd), 0o700), os.WriteFile(odd, []byte("no template"), 0o600)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ title, slug string }{{" Missing HSTS ", "missing-hsts"}, {"Missing HSTS", "missing-hsts-2"}, {"missing: HSTS", "missing-hsts-3"}, {"New", "new-2"}, {"Odd", "odd-2"}} {
		slug, err := s.CreateTemplate(c.title, s.NewTemplate("x"), alice)
		if err != nil || slug != c.slug {
			t.Fatalf("%q: %q, %v, want %q", c.title, slug, err, c.slug)
		}
		if tp, err := s.Template(slug); err != nil || tp.F.Meta.Title != strings.TrimSpace(c.title) {
			t.Fatalf("%s: %v, title %q", slug, err, tp.F.Meta.Title)
		}
	}
	long := strings.Repeat("a", 201)
	for _, bad := range []string{"", " ", "a\nb", "a\x00b", long} {
		if slug, err := s.CreateTemplate(bad, s.NewTemplate("x"), alice); !errors.Is(err, ErrInvalidValue) || slug != "" {
			t.Errorf("%.10q: %q, %v", bad, slug, err)
		}
		if err := s.UpdateTemplateHead("new-2", &bad, nil, alice); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("a change to %.10q: %v", bad, err)
		}
	}
	title, sev := "Newer", "high"
	if err := s.UpdateTemplateHead("new-2", &title, &sev, alice); err != nil {
		t.Fatal(err)
	}
	if tp, err := s.Template("new-2"); err != nil || tp.F.Meta.Title != title || tp.F.Meta.Severity != sev {
		t.Fatalf("%v, %+v", err, tp.F.Meta)
	}
	if err := s.UpdateTemplateHead("none", &title, nil, alice); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such template: %v", err)
	}
}

func TestTemplateSectionConflict(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	tp, _ := s.Template("hsts")
	body, _ := tp.F.Section("Description")
	if err := s.UpdateTemplateSection("hsts", "Description", "new text", BodyHash(body), alice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTemplateSection("hsts", "Description", "other", BodyHash(body), alice); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale base: %v", err)
	}
	if err := s.UpdateTemplateSection("hsts", "Description", "## bad", "", alice); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("bad body: %v", err)
	}
	tp, _ = s.Template("hsts")
	if body, _ := tp.F.Section("Description"); strings.TrimSpace(body) != "new text" {
		t.Fatalf("body %q", body)
	}
}

// Save on an unchanged section of a template makes no version of it, also on
// one that the file lacks and the page shows empty.
func TestTemplateSectionUnchangedIsNoop(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	head := mainLast(t, dir, "%H")
	for section, body := range map[string]string{"Proof": "\r\n", "Description": "The server does not send HSTS."} {
		tp, _ := s.Template("hsts")
		read, _ := tp.F.Section(section)
		if err := s.UpdateTemplateSection("hsts", section, body, BodyHash(read), alice); err != nil {
			t.Fatal(err)
		}
		if mainLast(t, dir, "%H") != head {
			t.Fatalf("%s made the commit %q", section, mainLast(t, dir, "%s"))
		}
	}
}

// A template's details rows are written as a finding's: per row against
// each row's base, or against the whole table's; a stale base is a
// conflict that writes nothing. Each write is one commit of the template.
func TestTemplateDetailsRows(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	if err := s.UpdateTemplateDetails("hsts", map[string]string{"Location": "/login  \n"}, nil, "", alice); err != nil {
		t.Fatal(err)
	}
	if got := mainLast(t, dir, "%an|%s"); got != "alice|templates: save hsts" {
		t.Fatalf("commit %q", got)
	}
	tp, _ := s.Template("hsts")
	if tp.F.Meta.Details["Location"] != "/login" {
		t.Fatalf("details %v", tp.F.Meta.Details)
	}
	read := RowHash("/login")
	if err := s.UpdateTemplateDetails("hsts", map[string]string{"Location": "/admin", "Cause": "no header"}, map[string]string{"Location": read, "Cause": RowHash("")}, "", alice); err != nil {
		t.Fatal(err)
	}
	head := mainLast(t, dir, "%H")
	if err := s.UpdateTemplateDetails("hsts", map[string]string{"Location": "/x"}, map[string]string{"Location": read}, "", alice); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale row: %v", err)
	}
	if err := s.UpdateTemplateDetails("hsts", map[string]string{"Location": "/x"}, nil, DetailsHash(tp.F.Meta), alice); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale table: %v", err)
	}
	if mainLast(t, dir, "%H") != head {
		t.Fatal("a refused write made a commit")
	}
	tp, _ = s.Template("hsts")
	if d := tp.F.Meta.Details; d["Location"] != "/admin" || d["Cause"] != "no header" {
		t.Fatalf("details %v", d)
	}
	if err := s.UpdateTemplateDetails("hsts", map[string]string{"Cause": "none sent"}, nil, DetailsHash(tp.F.Meta), alice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTemplateDetails("nope", map[string]string{"Cause": "x"}, nil, "", alice); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown template: %v", err)
	}
}

// A template's CVSS is written as a finding's: the vector sets the
// severity, reasons go with the values they explain, a row is checked
// against its own base, and a clear keeps the last severity. Each write is
// one commit of the template.
func TestTemplateCVSSRows(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	vec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	got, err := s.UpdateTemplateCVSS("hsts", CVSSChange{Vector: &vec, Reasons: map[string]string{"AV": "internet facing", "C": "dumps the table"}}, alice)
	if err != nil {
		t.Fatal(err)
	}
	if c := mainLast(t, dir, "%an|%s"); c != "alice|templates: save hsts" {
		t.Fatalf("commit %q", c)
	}
	tp, _ := s.Template("hsts")
	m := tp.F.Meta
	if m.CVSS != vec || m.Severity != "critical" || m.CVSSReasons["AV"] != "internet facing" || m.CVSSReasons["C"] != "dumps the table" {
		t.Fatalf("meta %+v", m)
	}
	if want := CVSSRowHashes(m); !reflect.DeepEqual(got, want) {
		t.Fatalf("bases %v, want %v", got, want)
	}
	// a reason alone, against its row's base; the vector stays
	if _, err := s.UpdateTemplateCVSS("hsts", CVSSChange{Reasons: map[string]string{"PR": "no login"}, Bases: map[string]string{"PR": got["PR"]}}, alice); err != nil {
		t.Fatal(err)
	}
	head := mainLast(t, dir, "%H")
	if _, err := s.UpdateTemplateCVSS("hsts", CVSSChange{Reasons: map[string]string{"PR": "x"}, Bases: map[string]string{"PR": got["PR"]}}, alice); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale reason: %v", err)
	}
	bad := "CVSS:3.1/AV:Q"
	if _, err := s.UpdateTemplateCVSS("hsts", CVSSChange{Vector: &bad}, alice); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("a bad vector: %v", err)
	}
	if mainLast(t, dir, "%H") != head {
		t.Fatal("a refused write made a commit")
	}
	tp, _ = s.Template("hsts")
	if tp.F.Meta.CVSS != vec || tp.F.Meta.CVSSReasons["PR"] != "no login" {
		t.Fatalf("meta %+v", tp.F.Meta)
	}
	// a clear takes the reasons and keeps the severity
	empty := ""
	if _, err := s.UpdateTemplateCVSS("hsts", CVSSChange{Vector: &empty}, alice); err != nil {
		t.Fatal(err)
	}
	tp, _ = s.Template("hsts")
	if m := tp.F.Meta; m.CVSS != "" || len(m.CVSSReasons) != 0 || m.Severity != "critical" {
		t.Fatalf("after the clear %+v", m)
	}
	if _, err := s.UpdateTemplateCVSS("nope", CVSSChange{Vector: &vec}, alice); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown template: %v", err)
	}
}

func TestCreateFindingFromTemplate(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "missing-hsts", "Missing HSTS header")
	ref, err := s.CreateFindingFrom(eng, "Missing HSTS on api", "missing-hsts", alice)
	if err != nil {
		t.Fatal(err)
	}
	m := ref.F.Meta
	if m.ID != "F-001" || m.Title != "Missing HSTS on api" || m.Author != "alice" || m.Severity != "low" || !strings.HasPrefix(m.CVSS, "CVSS:3.1/AV:N/AC:H") || m.Extra["template"] != "missing-hsts" {
		t.Fatalf("meta %+v", m)
	}
	got, err := s.Finding(eng, ref.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := got.F.Section("Description"); !strings.Contains(body, "HSTS") {
		t.Fatalf("description %q", body)
	}
	if _, err := s.CreateFindingFrom(eng, "x", "nope", alice); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown template: %v", err)
	}
}

// A template file that carries an assets list (pushed by hand: Save as
// template leaves it out) passes none of it to a finding made from it: the
// affected assets are each finding's own.
func TestFindingFromTemplateTakesNoAssets(t *testing.T) {
	s, _ := withEngagement(t)
	err := s.SaveTemplate("open-redirect", alice, func(*finding.Finding) (*finding.Finding, error) {
		f := s.NewTemplate("Open redirect")
		return f, f.SetMeta("assets", []map[string]any{{"host": "app.acme.test", "url": "/go"}})
	})
	if err != nil {
		t.Fatal(err)
	}
	if tp, _ := s.Template("open-redirect"); len(tp.F.Meta.Assets) != 1 {
		t.Fatalf("the template's assets: %+v", tp.F.Meta.Assets)
	}
	ref, err := s.CreateFindingFrom(eng, "Open redirect on /go", "open-redirect", alice)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Finding(eng, ref.Dir); len(got.F.Meta.Assets) != 0 || strings.Contains(string(got.F.Bytes()), "app.acme.test") {
		t.Fatalf("the finding took the template's assets: %+v", got.F.Meta.Assets)
	}
}

// Nor a retest result: a new finding is no copy.
func TestFindingFromTemplateTakesNoResult(t *testing.T) {
	s, _ := withEngagement(t)
	err := s.SaveTemplate("open-redirect", alice, func(*finding.Finding) (*finding.Finding, error) {
		f := s.NewTemplate("Open redirect")
		return f, f.SetMeta("retest_result", "fixed")
	})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.CreateFindingFrom(eng, "Open redirect on /go", "open-redirect", alice)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Finding(eng, ref.Dir); strings.Contains(string(got.F.Bytes()), "retest_result") {
		t.Fatalf("the finding took the template's result:\n%s", got.F.Bytes())
	}
}
