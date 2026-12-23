package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/scan"
)

// nessusFile is a report with every plugin on each of the hosts host-0 on.
func nessusFile(hosts int, plugins ...string) string {
	var b strings.Builder
	b.WriteString(`<NessusClientData_v2><Report name="r">`)
	for i := range hosts {
		fmt.Fprintf(&b, `<ReportHost name="host-%d.internal.example.test"><HostProperties><tag name="host-ip">192.0.2.%d</tag></HostProperties>`, i, i%250)
		for _, p := range plugins {
			fmt.Fprintf(&b, `<ReportItem port="445" severity="3" pluginID="%s" pluginName="Issue %s">`, p, p)
			if i == 0 {
				fmt.Fprintf(&b, "<description>About %s</description><solution>Fix %s</solution><plugin_output>Out %s</plugin_output><cve>CVE-2020-1000</cve>", p, p, p)
			}
			b.WriteString("</ReportItem>")
		}
		b.WriteString("</ReportHost>")
	}
	b.WriteString("</Report></NessusClientData_v2>")
	return b.String()
}

func importScan(t *testing.T, s *Store, file string) ScanImport {
	t.Helper()
	im, err := s.ImportScan(context.Background(), eng, `C:\scans\internal.nessus`, strings.NewReader(file), bPen, nil)
	if err != nil {
		t.Fatal(err)
	}
	return im
}

func scanList(t *testing.T, s *Store) []ScanIssue {
	t.Helper()
	l, err := s.ScanIssues(eng)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// draftScans makes drafts of ids as alice; every one must go through.
func draftScans(t *testing.T, s *Store, ids ...int64) []ScanTaken {
	t.Helper()
	got, err := s.DraftScanIssues(eng, ids, bPen)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range got {
		if g.Err != nil {
			t.Fatalf("issue %d: %v", g.ID, g.Err)
		}
	}
	return got
}

func findingFile(t *testing.T, dir, folder string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "engagements", eng, "findings", folder, "finding.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDraftScanIssues(t *testing.T) {
	s, dir := withEngagement(t)
	im := importScan(t, s, nessusFile(3, "10", "20"))
	if im.File != "internal.nessus" || im.By != "alice" || im.Tool != "nessus" || im.Issues != 2 || im.Assets != 6 || im.NewIssues != 2 || im.NewAssets != 6 || im.Size != int64(len(nessusFile(3, "10", "20"))) {
		t.Errorf("the import %+v", im)
	}
	l := scanList(t, s)
	got := draftScans(t, s, l[0].ID, l[1].ID)
	if len(got) != 2 || got[0].Ref != "F-001-issue-10" || got[1].Ref != "F-002-issue-20" {
		t.Fatalf("taken %+v", got)
	}
	if h := git(t, filepath.Join(dir, "engagements", eng), "log", "--format=%an|%s"); !strings.HasPrefix(h, "alice|F-002: create\nalice|F-001: create\n") {
		t.Errorf("commits:\n%s", h)
	}
	ref, err := s.Finding(eng, "F-001")
	if err != nil {
		t.Fatal(err)
	}
	m := ref.F.Meta
	if m.Title != "Issue 10" || m.Severity != "high" || m.CVSS != "" || m.Author != "alice" || m.Status != "draft" || len(m.Assets) != 3 ||
		m.Assets[1].Host != "host-1.internal.example.test" || m.Assets[1].Port != "445" || m.Assets[1].Note != "192.0.2.1" {
		t.Errorf("the finding %+v", m)
	}
	for sec, want := range map[string]string{"Description": "About 10", "Remediation": "Fix 10", "References": "- CVE-2020-1000", "Impact": "",
		"Steps to Reproduce": "host-0.internal.example.test:445\n\n```\nOut 10\n```"} {
		if body, ok := ref.F.Section(sec); !ok || strings.TrimSpace(body) != want {
			t.Errorf("%s: %q", sec, body)
		}
	}
	for _, is := range scanList(t, s) {
		if is.State != "finding" || !strings.HasPrefix(is.Ref, "F-00") || is.Fresh != 0 {
			t.Errorf("after it %+v", is)
		}
	}
	if l, err := s.DB().AuditLog(1); err != nil || len(l) != 1 || l[0].Action != "eng.scan_import" || l[0].Actor != "alice" || l[0].Target != eng || l[0].Detail != "nessus · 2 issues · 6 assets" {
		t.Errorf("the audit log %+v, %v", l, err)
	}
}

// Texts without a section of their own stand under a heading in the first
// one; with no section there are the assets and the severity.
func TestDraftScanSections(t *testing.T) {
	for _, c := range []struct {
		sections []string
		want     map[string]string
	}{
		{[]string{"Summary", "Recommendation"}, map[string]string{
			"Summary":        "### Description\n\nAbout 10\n\n### Evidence\n\nhost-0.internal.example.test:445\n\n```\nOut 10\n```\n\n### References\n\n- CVE-2020-1000",
			"Recommendation": "Fix 10"}},
		{[]string{"DESCRIPTION", "solution", "Evidence"}, map[string]string{
			"DESCRIPTION": "About 10\n\n### References\n\n- CVE-2020-1000", "solution": "Fix 10",
			"Evidence": "host-0.internal.example.test:445\n\n```\nOut 10\n```"}},
		{nil, map[string]string{}},
	} {
		s, _ := withEngagement(t)
		cfg := s.Config()
		cfg.Sections = c.sections
		s.SetConfig(cfg)
		importScan(t, s, nessusFile(1, "10"))
		got := draftScans(t, s, scanList(t, s)[0].ID)
		ref, err := s.Finding(eng, got[0].Ref)
		if err != nil {
			t.Fatal(err)
		}
		if len(ref.F.Sections) != len(c.want) || ref.F.Meta.Severity != "high" || len(ref.F.Meta.Assets) != 1 {
			t.Errorf("%v: %+v", c.sections, ref.F)
		}
		for sec, want := range c.want {
			if body, _ := ref.F.Section(sec); strings.TrimSpace(body) != want {
				t.Errorf("%v: %s: %q", c.sections, sec, body)
			}
		}
	}
}

func TestDraftScanTwice(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	var wg sync.WaitGroup
	got := make([][]ScanTaken, 4)
	for i := range got {
		wg.Go(func() { got[i], _ = s.DraftScanIssues(eng, []int64{id}, bRev) })
	}
	wg.Wait()
	made := 0
	for _, g := range got {
		if len(g) == 1 && g[0].Err == nil {
			made++
		} else if len(g) != 1 || g[0].Err.Error() != "F-001 already" {
			t.Errorf("skipped with %+v", g)
		}
	}
	refs, _ := s.ListFindings(eng)
	if made != 1 || len(refs) != 1 {
		t.Fatalf("%d made, %d findings", made, len(refs))
	}
}

// dropFinding takes a finding's folder out as a push does.
func dropFinding(t *testing.T, dir, folder string) {
	t.Helper()
	ed := filepath.Join(dir, "engagements", eng)
	git(t, ed, "rm", "-rq", "findings/"+folder)
	git(t, ed, "commit", "-qm", "drop")
}

func TestDraftScanGoneFinding(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	dropFinding(t, dir, draftScans(t, s, id)[0].Ref)
	if l := scanList(t, s); l[0].State != "new" || l[0].Ref != "" {
		t.Fatalf("the finding is gone: %+v", l[0])
	}
	if is, _, err := s.ScanIssue(eng, id, 0); err != nil || is.State != "new" || is.Ref != "" {
		t.Fatalf("the one issue: %+v, %v", is, err)
	}
	got := draftScans(t, s, id)
	if l := scanList(t, s); l[0].State != "finding" || l[0].Ref != got[0].Ref {
		t.Fatalf("taken again: %+v", l[0])
	}
}

// The number of a deleted draft goes to the next finding: the issue does not
// point at that one.
func TestDraftScanNumberUsedAgain(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	dropFinding(t, dir, draftScans(t, s, id)[0].Ref)
	other, err := s.CreateFinding(eng, "Another issue", bob)
	if err != nil || other.F.Meta.ID != "F-001" {
		t.Fatalf("the next finding %+v, %v", other, err)
	}
	was := findingFile(t, dir, other.Dir)
	if l := scanList(t, s); l[0].State != "new" || l[0].Ref != "" {
		t.Fatalf("the issue points at another finding: %+v", l[0])
	}
	importScan(t, s, nessusFile(2, "10"))
	if got := draftScans(t, s, id); got[0].Ref != "F-002-issue-10" {
		t.Errorf("drafted again: %+v", got)
	}
	if findingFile(t, dir, other.Dir) != was {
		t.Error("the other finding changed")
	}
}

func TestDraftScanTooManyAssets(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(5000, "10", "20"))
	importScan(t, s, nessusFile(5001, "20"))
	long := strings.ReplaceAll(nessusFile(3000, "30"), "internal", strings.Repeat("i", 200))
	importScan(t, s, long)
	l := scanList(t, s)
	got, err := s.DraftScanIssues(eng, []int64{l[1].ID, l[2].ID, l[0].ID}, bPen)
	if err != nil || len(got) != 3 {
		t.Fatalf("%+v, %v", got, err)
	}
	if got[0].Err == nil || got[0].Err.Error() != "more than 5,000 assets" || got[0].Ref != "" {
		t.Errorf("5,001 assets: %+v", got[0])
	}
	if got[1].Err == nil || got[1].Err.Error() != "too much text in the assets" {
		t.Errorf("long hosts: %+v", got[1])
	}
	if got[2].Err != nil || got[2].Ref != "F-001-issue-10" {
		t.Fatalf("5,000 assets: %+v", got[2])
	}
	if n := len(findingFile(t, dir, got[2].Ref)); n > 1<<20 {
		t.Errorf("the finding has %d bytes", n)
	}
	ref, err := s.Finding(eng, got[2].Ref)
	if err != nil || len(ref.F.Meta.Assets) != 5000 {
		t.Errorf("%d assets, %v", len(ref.F.Meta.Assets), err)
	}
	if h := git(t, filepath.Join(dir, "engagements", eng), "log", "--format=%s"); strings.Count(h, ": create") != 2 { // the engagement's and one
		t.Errorf("commits:\n%s", h)
	}
}

// A draft whose assets are within the limits but whose file is not, as marks
// in a host are written twice.
func TestDraftScanTooLargeFile(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, strings.NewReplacer(`"host-ip"`, `"host-ip"`, "host-", "#", "internal", strings.Repeat("'", 74)).Replace(nessusFile(4900, "10")))
	got, err := s.DraftScanIssues(eng, []int64{scanList(t, s)[0].ID}, bPen)
	if err != nil || len(got) != 1 || got[0].Err == nil || got[0].Err.Error() != "too much text in the assets" {
		t.Fatalf("%+v, %v", got, err)
	}
	if refs, _ := s.ListFindings(eng); len(refs) != 0 {
		t.Errorf("%d findings", len(refs))
	}
}

func TestDraftScanStopBeforeLink(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	first := draftScans(t, s, id)[0].Ref
	for _, q := range []string{"UPDATE scan_issues SET state = 'new', ref = ''", "UPDATE scan_assets SET taken = 0"} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	was := findingFile(t, dir, first)
	if l := scanList(t, s); l[0].State != "new" {
		t.Fatalf("%+v", l[0])
	}
	if got := draftScans(t, s, id); got[0].Ref != "F-002-issue-10" || findingFile(t, dir, first) != was {
		t.Errorf("%+v", got)
	}
}

func TestDraftScanLimits(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	for name, ids := range map[string][]int64{"none": nil, "51": make([]int64, MaxScanPick+1)} {
		if got, err := s.DraftScanIssues(eng, ids, bPen); !errors.Is(err, ErrInvalidValue) || got != nil {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	got, err := s.DraftScanIssues(eng, []int64{id, 999, id}, bPen)
	if err != nil || len(got) != 2 || got[0].Err != nil || got[1].Err == nil || got[1].Err.Error() != "unknown issue" {
		t.Errorf("a doubled and an unknown one: %+v, %v", got, err)
	}
	if _, err := s.DraftScanIssues("nope", []int64{id}, bPen); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement: %v", err)
	}
}

func TestImportScanAgain(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(2, "10"))
	folder := draftScans(t, s, scanList(t, s)[0].ID)[0].Ref
	was := findingFile(t, dir, folder)
	importScan(t, s, nessusFile(2, "10"))
	if l := scanList(t, s); len(l) != 1 || l[0].Fresh != 0 || l[0].State != "finding" {
		t.Errorf("the same file: %+v", l)
	}
	importScan(t, s, nessusFile(5, "10"))
	if l := scanList(t, s); len(l) != 1 || l[0].Fresh != 3 || l[0].Assets != 5 {
		t.Errorf("three more hosts: %+v", l)
	}
	if refs, _ := s.ListFindings(eng); len(refs) != 1 || findingFile(t, dir, folder) != was {
		t.Error("an import changed the findings")
	}
	if l, err := s.ScanImports(eng); err != nil || len(l) != 3 || l[0].NewAssets != 3 {
		t.Errorf("the imports %+v, %v", l, err)
	}
}

func TestImportScanRefused(t *testing.T) {
	s, _ := withEngagement(t)
	file := nessusFile(2, "10")
	gone := errors.New("not on the team any more")
	for name, c := range map[string]struct {
		file  string
		still func() error
	}{
		"broken":       {file[:len(file)-30], nil},
		"another file": {"hello", nil},
		"the account":  {file, func() error { return gone }},
	} {
		_, err := s.ImportScan(context.Background(), eng, "x", strings.NewReader(c.file), bPen, c.still)
		var bad *scan.Error
		if errors.As(err, &bad) == (c.still != nil) || c.still != nil && err != gone {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, table := range []string{"scan_imports", "scan_issues", "scan_assets", "audit WHERE action = 'eng.scan_import'"} {
		var n int
		if err := s.DB().QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows, %v", table, n, err)
		}
	}
}

func TestImportScanBusy(t *testing.T) {
	s, _ := withEngagement(t)
	var ws []*io.PipeWriter
	errs := make(chan error, maxScans)
	for range maxScans {
		r, w := io.Pipe()
		ws = append(ws, w)
		go func() {
			_, err := s.ImportScan(context.Background(), eng, "x", r, bPen, nil)
			errs <- err
		}()
		if _, err := w.Write([]byte("<Ness")); err != nil { // returns once the file is being read
			t.Fatal(err)
		}
	}
	if _, err := s.ImportScan(context.Background(), eng, "x", unread{t}, bPen, nil); !errors.Is(err, ErrScanBusy) {
		t.Fatalf("one more: %v", err)
	}
	for _, w := range ws {
		w.Close()
		<-errs
	}
	importScan(t, s, nessusFile(1, "10"))
}

// unread is a file nobody may read.
type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) { u.t.Error("the file is read"); return 0, io.EOF }

func TestImportScanArchived(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportScan(context.Background(), eng, "x", unread{t}, bPen, nil); !errors.Is(err, ErrArchived) {
		t.Errorf("import: %v", err)
	}
	if got, err := s.DraftScanIssues(eng, []int64{id}, bPen); !errors.Is(err, ErrArchived) || len(got) != 0 {
		t.Errorf("draft: %+v, %v", got, err)
	}
	if refs, _ := s.ListFindings(eng); len(refs) != 0 {
		t.Error("a finding was made")
	}
	if len(scanList(t, s)) != 1 {
		t.Error("the list is not readable")
	}
	if _, err := s.ImportScan(context.Background(), "nope", "x", unread{t}, bPen, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement: %v", err)
	}
}

func TestImportScanFileName(t *testing.T) {
	for in, want := range map[string]string{"a.nessus": "a.nessus", "/x/y/b.nessus": "b.nessus", `C:\x\c.nessus`: "c.nessus", "": "—", "/": "—", "..": "—", "\n": "—",
		"d\u202e\x00.nessus": "d.nessus", strings.Repeat("n", 300): strings.Repeat("n", 199) + "…"} {
		if got := scanFileName(in); got != want {
			t.Errorf("%q is %q, want %q", in, got, want)
		}
	}
}

// Log lines have the engagement, the account, the tool and numbers: no file
// name, title or host.
func TestScanLog(t *testing.T) {
	s, _ := withEngagement(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	importScan(t, s, nessusFile(2, "10"))
	file := strings.Replace(nessusFile(1, "10"), "</Report>", "</marker>", 1)
	if _, err := s.ImportScan(context.Background(), eng, "internal.nessus", strings.NewReader(file), config.User{Username: "bob"}, nil); err == nil {
		t.Fatal("not refused")
	}
	draftScans(t, s, scanList(t, s)[0].ID)
	in, no := out.With("scan imported"), out.With("scan refused")
	if len(in) != 1 || in[0].Str("eng") != eng || in[0].Str("user") != "alice" || in[0].Str("tool") != "nessus" || in[0].Str("issues") != "1" || in[0].Str("assets") != "2" ||
		in[0].Str("bytes") != fmt.Sprint(len(nessusFile(2, "10"))) || !in[0].Has("ms") {
		t.Errorf("scan imported:\n%s", out.Text())
	}
	if len(no) != 1 || no[0].Str("eng") != eng || no[0].Str("user") != "bob" || no[0].Has("tool") || !no[0].Has("bytes") || !no[0].Has("ms") {
		t.Errorf("scan refused:\n%s", out.Text())
	}
	for _, private := range []string{"internal", "host-", "Issue", "issue-10", "marker"} {
		if strings.Contains(out.Text(), private) {
			t.Errorf("the log holds %q:\n%s", private, out.Text())
		}
	}
}

// The list of an issue's assets can be cut; the count is of all.
func TestScanIssueAssets(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(5, "10"))
	is, as, err := s.ScanIssue(eng, scanList(t, s)[0].ID, 2)
	if err != nil || len(as) != 2 || is.Assets != 5 || is.Description != "About 10" {
		t.Errorf("%+v, %+v, %v", is, as, err)
	}
	if _, _, err := s.ScanIssue(eng, 999, 2); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown issue: %v", err)
	}
	if !bytes.Contains([]byte(is.Evidence), []byte("Out 10")) {
		t.Errorf("evidence %q", is.Evidence)
	}
}
