package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/scan"
	"github.com/abno525/yars/internal/workflow"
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
	l, err := s.ScanIssues(eng, uDora)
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
	if is, _, err := s.ScanIssue(eng, id, 0, uDora); err != nil || is.State != "new" || is.Ref != "" {
		t.Fatalf("the one issue: %+v, %v", is, err)
	}
	got := draftScans(t, s, id)
	if l := scanList(t, s); l[0].State != "finding" || l[0].Ref != got[0].Ref {
		t.Fatalf("taken again: %+v", l[0])
	}
}

// numberAgain makes another finding under F-001, the number of the deleted folder
// that the one scan issue is linked to, as before the numbers of deleted
// findings were kept.
func numberAgain(t *testing.T, s *Store, folder string) FindingRef {
	t.Helper()
	link := func(ref string) {
		t.Helper()
		if _, err := s.DB().Exec("UPDATE scan_issues SET ref = ?", ref); err != nil {
			t.Fatal(err)
		}
	}
	link("") // else the link keeps the number
	ref, err := s.CreateFinding(eng, "Another issue", bob)
	if err != nil || ref.F.Meta.ID != "F-001" {
		t.Fatalf("the next finding %+v, %v", ref, err)
	}
	link(folder)
	return ref
}

// Before the numbers of deleted findings were kept, that of a deleted draft went
// to the next finding: the issue does not point at that one.
func TestDraftScanNumberUsedAgain(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	folder := draftScans(t, s, id)[0].Ref
	dropFinding(t, dir, folder)
	other := numberAgain(t, s, folder)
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
	if l, err := s.ScanImports(eng, uDora); err != nil || len(l) != 3 || l[0].NewAssets != 3 {
		t.Errorf("the imports %+v, %v", l, err)
	}
}

func TestImportScanRefused(t *testing.T) {
	s, _ := withEngagement(t)
	file := nessusFile(2, "10")
	gone := errors.New("not on the team any more")
	for name, c := range map[string]struct {
		file  string
		still func() (config.User, error)
	}{
		"broken":       {file[:len(file)-30], nil},
		"another file": {"hello", nil},
		"the account":  {file, func() (config.User, error) { return bPen, gone }},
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

// scanFile is a report of whole items by host: "host|port|severity|plugin|name|children".
func scanFile(items ...string) string {
	var b strings.Builder
	b.WriteString(`<NessusClientData_v2><Report name="r">`)
	for _, it := range items {
		f := strings.SplitN(it, "|", 6)
		fmt.Fprintf(&b, `<ReportHost name="%s"><ReportItem port="%s" severity="%s" pluginID="%s" pluginName="%s">%s</ReportItem></ReportHost>`, f[0], f[1], f[2], f[3], f[4], f[5])
	}
	b.WriteString("</Report></NessusClientData_v2>")
	return b.String()
}

// Several issues are one draft: the worst gives its title and severity, and
// every asset is in it once.
func TestMergeScanIssues(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, scanFile(
		"a.test|443|2|10|Old TLS|<description>TLS 1.0</description><solution>Fix 10</solution><plugin_output>Out 10</plugin_output><cve>CVE-2020-1</cve><cve>CVE-2020-1000</cve>",
		"b.test|443|2|10|Old TLS|",
		"A.test|443|3|20|Weak # cipher #|<description>RC4</description><solution>Fix 20</solution><plugin_output>Out 20</plugin_output><cve>CVE-2020-1000</cve><cve>CVE-2020-2000</cve>",
		"c.test|443|2|30|*None*|",
		"d.test|0|1|40|Left|"))
	if _, err := s.DB().Exec("UPDATE scan_assets SET note = 'n' || issue WHERE host = 'a.test'"); err != nil {
		t.Fatal(err)
	}
	l := scanList(t, s)
	ref, err := s.MergeScanIssues(eng, []int64{l[2].ID, l[0].ID, l[1].ID, l[0].ID}, bPen)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Dir != "F-001-weak-cipher" {
		t.Errorf("the folder %q", ref.Dir)
	}
	if ref, err = s.Finding(eng, ref.Dir); err != nil {
		t.Fatal(err)
	}
	m := ref.F.Meta
	if m.Title != "Weak # cipher #" || m.Severity != "high" || m.Author != "alice" || m.CVSS != "" {
		t.Errorf("the finding %+v", m)
	}
	var as []string
	for _, a := range m.Assets {
		as = append(as, a.Host+":"+a.Port+" "+a.Note)
	}
	if got, want := strings.Join(as, ", "), fmt.Sprintf("A.test:443 n%d; n%d, b.test:443 , c.test:443 ", l[1].ID, l[0].ID); got != want {
		t.Errorf("the assets %q, want %q", got, want)
	}
	for sec, want := range map[string]string{
		"Description": "### Weak # cipher \\#\n\nRC4\n\n### Old TLS\n\nTLS 1.0\n\n### \\*None\\*",
		"Remediation": "Fix 20", "Steps to Reproduce": "A.test:443\n\n```\nOut 20\n```",
		"References": "- CVE-2020-1000\n- CVE-2020-2000"} {
		if body, _ := ref.F.Section(sec); strings.TrimSpace(body) != want {
			t.Errorf("%s: %q, want %q", sec, body, want)
		}
	}
	if h := git(t, filepath.Join(dir, "engagements", eng), "log", "--format=%an|%s"); strings.Count(h, "alice|F-") != 1 {
		t.Errorf("commits:\n%s", h)
	}
	for i, is := range scanList(t, s) {
		if i < 3 && (is.State != "finding" || is.Ref != ref.Dir || is.Fresh != 0) || i == 3 && is.State != "new" {
			t.Errorf("issue %d: %+v", i, is)
		}
	}
}

func TestMergeScanIssuesRefused(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(3000, "10"))
	importScan(t, s, strings.ReplaceAll(nessusFile(3000, "20"), "host-", "other-"))
	importScan(t, s, nessusFile(2, "30", "40", "50"))
	long := func(plugin string) string {
		return "a.test|1|1|" + plugin + "|Long " + plugin + "|<description>" + strings.Repeat("&lt;", 20000) + "</description>"
	}
	var items []string
	for i := range 13 {
		items = append(items, long(fmt.Sprint(100+i)))
	}
	importScan(t, s, scanFile(items...))
	l := scanList(t, s)
	draftScans(t, s, l[2].ID)
	var texts []int64
	for _, is := range l[5:] {
		texts = append(texts, is.ID)
	}
	was := scanList(t, s)
	for _, c := range []struct {
		name  string
		ids   []int64
		value bool // ErrInvalidValue
		want  string
	}{
		{"none", nil, true, "tick at least two"},
		{"one twice", []int64{l[3].ID, l[3].ID}, true, "tick at least two"},
		{"51", make([]int64, MaxScanPick+1), true, "select at most 50 issues"},
		{"an unknown one", []int64{l[3].ID, 999}, false, "unknown issue"},
		{"a taken one", []int64{l[3].ID, l[2].ID}, false, "Issue 30: F-001 already"},
		{"too many assets", []int64{l[0].ID, l[1].ID}, false, "more than 5,000 assets"},
		{"too much text", texts, true, "too much text: take fewer issues"},
	} {
		ref, err := s.MergeScanIssues(eng, c.ids, bPen)
		if err == nil || errors.Is(err, ErrInvalidValue) != c.value || strings.TrimPrefix(err.Error(), ErrInvalidValue.Error()+": ") != c.want || ref.Dir != "" {
			t.Errorf("%s: %+v, %v", c.name, ref.Dir, err)
		}
	}
	// the refusal of one issue says which one, its title apart from the reason
	for id, want := range map[int64]ScanPickError{l[2].ID: {ID: l[2].ID, Title: "Issue 30", Reason: "F-001 already"}, 999: {ID: 999, Reason: "unknown issue"}} {
		var got *ScanPickError
		if _, err := s.MergeScanIssues(eng, []int64{l[3].ID, id}, bPen); !errors.As(err, &got) || *got != want {
			t.Errorf("issue %d: %#v", id, err)
		}
	}
	if refs, _ := s.ListFindings(eng); len(refs) != 1 || !slices.Equal(scanList(t, s), was) {
		t.Error("a refused run wrote something")
	}
	if _, err := s.MergeScanIssues("nope", []int64{1, 2}, bPen); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement: %v", err)
	}
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MergeScanIssues(eng, []int64{l[3].ID, l[4].ID}, bPen); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
}

// A commit that fails links nothing.
func TestMergeScanIssuesNoCommit(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(1, "10", "20"))
	l := scanList(t, s)
	hooks := filepath.Join(strings.TrimSpace(git(t, filepath.Join(dir, "engagements", eng), "rev-parse", "--absolute-git-dir")), "hooks")
	os.MkdirAll(hooks, 0o755)
	if err := os.WriteFile(filepath.Join(hooks, "pre-commit"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MergeScanIssues(eng, []int64{l[0].ID, l[1].ID}, bPen); err == nil {
		t.Fatal("the commit did not fail")
	}
	if !slices.Equal(scanList(t, s), l) {
		t.Errorf("linked: %+v", scanList(t, s))
	}
	var n int
	if err := s.DB().QueryRow("SELECT count(*) FROM scan_issues WHERE state <> 'new'").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows have a link, %v", n, err)
	}
}

// One draft and To drafts at once: no issue is in two findings.
func TestMergeScanIssuesOnce(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(1, "10", "20"))
	l := scanList(t, s)
	ids := []int64{l[0].ID, l[1].ID}
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			if i%2 == 0 {
				s.MergeScanIssues(eng, ids, bPen)
			} else {
				s.DraftScanIssues(eng, ids, bRev)
			}
		})
	}
	wg.Wait()
	refs, err := s.ListFindings(eng)
	l = scanList(t, s)
	want := 2
	if l[0].Ref == l[1].Ref {
		want = 1
	}
	if err != nil || len(refs) != want || l[0].State != "finding" || l[1].State != "finding" {
		t.Errorf("%d findings, %+v, %v", len(refs), l, err)
	}
}

// leadScans puts ids on the team board as alice; every one must go through.
func leadScans(t *testing.T, s *Store, ids ...int64) []ScanTaken {
	t.Helper()
	got, err := s.LeadScanIssues(eng, ids, bPen)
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

func noteTexts(t *testing.T, s *Store, num int) (out []string) {
	t.Helper()
	msgs, _, err := s.NoteMessages(eng, num, 50, uDora)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if m.Kind != "msg" || m.User != "alice" {
			t.Errorf("an entry %+v", m)
		}
		out = append(out, m.Text)
	}
	return out
}

func TestLeadScanIssues(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(3, "10", "20"))
	long := strings.Repeat("&lt;", 6000)
	importScan(t, s, scanFile("a.test|1|1|30|&lt;b&gt; # 30|", "a.test|1|2|40|Long|<description>"+long+"</description><plugin_output>"+strings.Repeat("x", 5000)+"</plugin_output><solution>"+long+"</solution>"))
	cfg := s.Config()
	cfg.Severities = []string{"critical", "high", "medium", "info"} // no low
	s.SetConfig(cfg)
	told := 0
	s.OnChange(func(c Change) {
		if c.Kind == ChangeBoard {
			told++
		}
	})
	before := git(t, filepath.Join(dir, "engagements", eng), "rev-parse", "HEAD")
	l := scanList(t, s)
	got := leadScans(t, s, l[0].ID, l[1].ID, l[2].ID, l[3].ID, l[0].ID)
	if len(got) != 4 || got[0].Ref != "L-001" || got[3].Ref != "L-004" {
		t.Fatalf("taken %+v", got)
	}
	if told != 1 {
		t.Errorf("the board's readers are told %d times", told)
	}
	if git(t, filepath.Join(dir, "engagements", eng), "rev-parse", "HEAD") != before {
		t.Error("a lead made a commit")
	}
	n, err := s.Note(eng, 1, uDora)
	if err != nil || n.Title != "Issue 10" || n.Host != "host-0.internal.example.test" || n.State != "open" || n.Severity != "high" || n.Author != "alice" || n.Replies != 1 {
		t.Errorf("the lead %+v, %v", n, err)
	}
	if m := noteTexts(t, s, 1); len(m) != 2 || m[0] != "About 10" || m[1] != "3 assets\n\n### Solution\n\nFix 10\n\n### Evidence\n\nhost-0.internal.example.test:445\n\n```\nOut 10\n```" {
		t.Errorf("the messages %q", m)
	}
	// without a text the title; without its severity in the configuration none
	if n, _ := s.Note(eng, 3, uDora); n.Severity != "" || n.Title != "<b> # 30" {
		t.Errorf("%+v", n)
	}
	if m := noteTexts(t, s, 3); len(m) != 2 || m[0] != `\<b> # 30` || m[1] != "1 asset" {
		t.Errorf("the messages %q", m)
	}
	for i, text := range noteTexts(t, s, 4) {
		if n := len([]rune(text)); n > chat.MaxText || n < chat.MaxText-20 || !strings.HasSuffix(text, "\n\n[cut]") || finding.ValidateBody(text) != nil {
			t.Errorf("long message %d: %d characters, ends %q", i, n, text[len(text)-20:])
		}
	}
	for i, is := range scanList(t, s) {
		if is.State != "lead" || is.Ref != fmt.Sprintf("L-%03d", i+1) || is.Fresh != 0 {
			t.Errorf("after it %+v", is)
		}
	}
	// taken: no second lead, no draft
	for name, run := range map[string]func(string, []int64, config.User) ([]ScanTaken, error){"lead": s.LeadScanIssues, "draft": s.DraftScanIssues} {
		if got, err := run(eng, []int64{l[0].ID, 999}, bRev); err != nil || len(got) != 2 || got[0].Err == nil || got[0].Err.Error() != "L-001 already" || got[1].Err == nil || got[1].Err.Error() != "unknown issue" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if told != 1 {
		t.Error("told of nothing")
	}
	for name, ids := range map[string][]int64{"none": nil, "51": make([]int64, MaxScanPick+1)} {
		if got, err := s.LeadScanIssues(eng, ids, bPen); !errors.Is(err, ErrInvalidValue) || got != nil {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LeadScanIssues(eng, []int64{l[0].ID}, bPen); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
}

// A scanner's text can hold @name: nobody is notified.
func TestLeadScanNoMention(t *testing.T) {
	s, _ := withEngagement(t)
	var got []Event
	s.OnEvent(func(e Event) { got = append(got, e) })
	importScan(t, s, scanFile("a.test|1|2|10|Ask @bob|<description>ask @bob</description><solution>@bob knows</solution>"))
	id := scanList(t, s)[0].ID
	leadScans(t, s, id)
	if m := noteTexts(t, s, 1); m[0] != "ask @bob" {
		t.Fatalf("the messages %q", m)
	}
	if len(got) != 0 {
		t.Errorf("events %+v", got)
	}
}

// The finding of a scan issue's lead has every asset of the issue, those too
// that came after the lead; the issue then is that finding's.
func TestMakeFindingOfScanLead(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(300, "10"))
	id := scanList(t, s)[0].ID
	leadScans(t, s, id)
	importScan(t, s, nessusFile(303, "10"))
	if is := scanList(t, s)[0]; is.Fresh != 3 {
		t.Fatalf("before it %+v", is)
	}
	s.SetNoteState(eng, 1, "open", "confirmed", bRev)
	ref, err := s.MakeFinding(eng, 1, bRev)
	if err != nil {
		t.Fatal(err)
	}
	if ref, err = s.Finding(eng, ref.Dir); err != nil {
		t.Fatal(err)
	}
	if m := ref.F.Meta; len(m.Assets) != 303 || m.Assets[0] != (finding.Asset{Host: "host-0.internal.example.test", Port: "445", Note: "192.0.2.0"}) || m.Severity != "high" || m.Author != "bob" {
		t.Errorf("%d assets, %+v", len(m.Assets), m.Assets[0])
	} else if len(m.FoundBy) != 0 { // the scanner found it, not who took it to the board
		t.Errorf("found by %v", m.FoundBy)
	}
	if is := scanList(t, s)[0]; is.State != "finding" || is.Ref != ref.Dir || is.Fresh != 0 {
		t.Errorf("the issue %+v", is)
	}
	// and it is new again when the finding goes
	dropFinding(t, dir, ref.Dir)
	if is := scanList(t, s)[0]; is.State != "new" {
		t.Errorf("without the finding %+v", is)
	}
}

func TestMakeFindingOfEditedScanLead(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(2, "10", "20", "30"))
	l := scanList(t, s)
	leadScans(t, s, l[0].ID, l[1].ID, l[2].ID)
	for i, c := range []struct{ host, want string }{
		{"https://other.test/x", "https://other.test/x|host-0.internal.example.test|host-1.internal.example.test"},
		{"HOST-1.internal.example.test", "host-0.internal.example.test|host-1.internal.example.test"},
		{"", "host-0.internal.example.test|host-1.internal.example.test"},
	} {
		if err := s.EditNote(eng, i+1, "", "Issue", c.host, bPen); err != nil {
			t.Fatal(err)
		}
		s.SetNoteState(eng, i+1, "open", "info", bPen)
		ref, err := s.MakeFinding(eng, i+1, bPen)
		if err != nil {
			t.Fatal(err)
		}
		var as []string
		for _, a := range ref.F.Meta.Assets {
			as = append(as, a.Host+a.URL)
		}
		if got := strings.Join(as, "|"); got != c.want {
			t.Errorf("host %q: %s, want %s", c.host, got, c.want)
		}
	}
}

// Over the limit the lead stays as it was.
func TestMakeFindingOfScanLeadTooMany(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(2, "10"))
	leadScans(t, s, scanList(t, s)[0].ID)
	importScan(t, s, nessusFile(5001, "10"))
	s.SetNoteState(eng, 1, "open", "confirmed", bPen)
	claimed := false
	s.beforeClaim = func() { claimed = true }
	_, err := s.MakeFinding(eng, 1, bPen)
	var d *workflow.Denied
	if !errors.As(err, &d) || d.Reason != "more than 5,000 assets" || claimed {
		t.Errorf("%v, claimed %v", err, claimed)
	}
	if n, _ := s.Note(eng, 1, uDora); n.Pending || n.Finding != "" || n.State != "confirmed" {
		t.Errorf("the lead %+v", n)
	}
	if is := scanList(t, s)[0]; is.State != "lead" || is.Fresh != 4999 {
		t.Errorf("the issue %+v", is)
	}
}

// addOne adds the new assets of one issue as u and returns the outcome's reason.
func addOne(t *testing.T, s *Store, id int64, u config.User) string {
	t.Helper()
	got, err := s.AddScanAssets(eng, []int64{id}, u)
	if err != nil || len(got) != 1 {
		t.Fatalf("%+v, %v", got, err)
	}
	if got[0].Err != nil {
		return got[0].Err.Error()
	}
	return ""
}

func assetHosts(t *testing.T, s *Store, folder string) string {
	t.Helper()
	var out []string
	for _, a := range load(t, s, folder).F.Meta.Assets {
		out = append(out, strings.TrimSuffix(a.Host, ".internal.example.test")+a.URL+" "+a.Note)
	}
	return strings.Join(out, ", ")
}

func TestAddScanAssets(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(2, "10"))
	id := scanList(t, s)[0].ID
	if why := addOne(t, s, id, bPen); why != "nothing new" {
		t.Errorf("a new issue: %q", why)
	}
	fd := draftScans(t, s, id)[0].Ref
	if why := addOne(t, s, id, bPen); why != "nothing new" {
		t.Errorf("nothing came: %q", why)
	}
	// what the author did with the list stays: a host taken out does not come
	// back, one put in by hand is not there twice
	if err := s.UpdateAssets(eng, fd, []finding.Asset{{Host: "host-0.internal.example.test", Port: "445", Note: "mine"}, {Host: "HOST-2.internal.example.test", Port: "445"}}, "", bPen); err != nil {
		t.Fatal(err)
	}
	importScan(t, s, nessusFile(4, "10"))
	head := func() string { return git(t, filepath.Join(dir, "engagements", eng), "log", "--format=%an|%s") }
	n := strings.Count(head(), "\n")
	if why := addOne(t, s, id, bRev); why != "" {
		t.Fatal(why)
	}
	if got := assetHosts(t, s, fd); got != "host-0 mine, HOST-2 , host-3 192.0.2.3" {
		t.Errorf("the assets %q", got)
	}
	if h := head(); strings.Count(h, "\n") != n+1 || !strings.HasPrefix(h, "bob|F-001: edit assets\n") {
		t.Errorf("commits:\n%s", h)
	}
	if is := scanList(t, s)[0]; is.Fresh != 0 || is.State != "finding" || is.Ref != fd || is.Assets != 4 {
		t.Errorf("after it %+v", is)
	}
	// all of them there already: no commit
	rows := append(slices.Clone(load(t, s, fd).F.Meta.Assets), finding.Asset{Host: "host-4.internal.example.test", Port: "445"})
	if err := s.UpdateAssets(eng, fd, rows, "", bPen); err != nil {
		t.Fatal(err)
	}
	importScan(t, s, nessusFile(5, "10"))
	was := head()
	if why := addOne(t, s, id, bPen); why != "" || head() != was || scanList(t, s)[0].Fresh != 0 {
		t.Errorf("nothing lacks: %q, %+v", why, scanList(t, s)[0])
	}

	// in verification the change takes the sign-off back, as an edit does
	step := func(act workflow.Action, u config.User) {
		t.Helper()
		if err := s.Transition(eng, fd, act, "", u); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetReviewers(eng, fd, []string{"bob"}, bPen); err != nil {
		t.Fatal(err)
	}
	step(workflow.Submit, bPen)
	step(workflow.Clear, bRev)
	importScan(t, s, nessusFile(6, "10"))
	if why := addOne(t, s, id, bPen); why != "" {
		t.Fatal(why)
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", bDir); !denied(err) {
		t.Errorf("approved without a new sign-off: %v", err)
	}
	step(workflow.Clear, bRev)
	step(workflow.Approve, bDir)

	// complete: a director's
	importScan(t, s, nessusFile(7, "10"))
	was = head()
	if why := addOne(t, s, id, bPen); why != "this finding is complete; only a director or a lead can edit it" || head() != was || scanList(t, s)[0].Fresh != 1 {
		t.Errorf("alice on a complete one: %q, %+v", why, scanList(t, s)[0])
	}
	if why := addOne(t, s, id, bDir); why != "" || load(t, s, fd).F.Meta.Status != "complete" || scanList(t, s)[0].Fresh != 0 {
		t.Errorf("dora on a complete one: %q, %s", why, load(t, s, fd).F.Meta.Status)
	}
	if got := assetHosts(t, s, fd); !strings.HasSuffix(got, "host-5 192.0.2.5, host-6 192.0.2.6") {
		t.Errorf("the assets %q", got)
	}

	got, err := s.AddScanAssets(eng, []int64{999}, bPen)
	if err != nil || got[0].Err == nil || got[0].Err.Error() != "unknown issue" {
		t.Errorf("unknown: %+v, %v", got, err)
	}
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddScanAssets(eng, []int64{id}, bDir); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
}

func TestAddScanAssetsLead(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	leadScans(t, s, id)
	importScan(t, s, strings.Replace(nessusFile(4, "10"), `"host-1.internal.example.test"`, `"*x* @bob"`, 1))
	told, events := 0, 0
	s.OnChange(func(c Change) {
		if c.Kind == ChangeBoard {
			told++
		}
	})
	s.OnEvent(func(Event) { events++ })
	if why := addOne(t, s, id, bPen); why != "" {
		t.Fatal(why)
	}
	m := noteTexts(t, s, 1)
	if len(m) != 3 || !strings.HasPrefix(m[2], "3 new assets\n\n- ") || strings.Count(m[2], "\n- ") != 3 || !strings.Contains(m[2], `- \*x\* @bob:445`) || !strings.Contains(m[2], "- host-3.internal.example.test:445") {
		t.Errorf("the messages %q", m)
	}
	if told != 1 || events != 0 {
		t.Errorf("told %d times, %d events", told, events)
	}
	if is := scanList(t, s)[0]; is.State != "lead" || is.Ref != "L-001" || is.Fresh != 0 {
		t.Errorf("after it %+v", is)
	}
	if why := addOne(t, s, id, bPen); why != "nothing new" || told != 1 {
		t.Errorf("again: %q, told %d times", why, told)
	}
	// a lead that is a finding, its issue not linked to that one
	importScan(t, s, nessusFile(6, "10"))
	if _, err := s.DB().Exec("UPDATE board_notes SET finding = 'F-009'"); err != nil {
		t.Fatal(err)
	}
	if why := addOne(t, s, id, bPen); why != "L-001 is a finding now" || scanList(t, s)[0].Fresh == 0 || len(noteTexts(t, s, 1)) != 3 {
		t.Errorf("a locked lead: %q, %+v", why, scanList(t, s)[0])
	}
}

// The folder of the finding is gone and its number is another finding's.
func TestAddScanAssetsNumberUsedAgain(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	fd := draftScans(t, s, id)[0].Ref
	importScan(t, s, nessusFile(2, "10"))
	dropFinding(t, dir, fd)
	other := numberAgain(t, s, fd)
	was := findingFile(t, dir, other.Dir)
	if why := addOne(t, s, id, bPen); why != "nothing new" || findingFile(t, dir, other.Dir) != was {
		t.Errorf("%q", why)
	}
}

// After a merge the issue is the target's: its new hosts go there. So they do
// for a merge from before issues went along, through a second merge too.
func TestAddScanAssetsMerged(t *testing.T) {
	for _, old := range []bool{false, true} {
		s, _ := withEngagement(t)
		dst, err := s.CreateFinding(eng, "Target", alice)
		if err != nil {
			t.Fatal(err)
		}
		mid, err := s.CreateFinding(eng, "Between", alice)
		if err != nil {
			t.Fatal(err)
		}
		importScan(t, s, nessusFile(1, "10"))
		id := scanList(t, s)[0].ID
		src := draftScans(t, s, id)[0].Ref
		importScan(t, s, nessusFile(2, "10"))
		for _, m := range [][2]string{{src, mid.Dir}, {mid.Dir, dst.Dir}} {
			if err := s.Merge(eng, m[0], m[1], uDora); err != nil {
				t.Fatal(err)
			}
		}
		if old {
			if _, err := s.DB().Exec("UPDATE scan_issues SET ref = ?", src); err != nil {
				t.Fatal(err)
			}
		} else if is := scanList(t, s)[0]; is.State != "finding" || is.Ref != dst.Dir || is.Fresh != 1 {
			t.Errorf("after the merges %+v", is)
		}
		if why := addOne(t, s, id, bPen); why != "" {
			t.Errorf("old %v: %q", old, why)
		}
		if got := assetHosts(t, s, dst.Dir); got != "host-0 192.0.2.0, host-1 192.0.2.1" {
			t.Errorf("old %v: the target has %q", old, got)
		}
		if got := assetHosts(t, s, src); got != "host-0 192.0.2.0" {
			t.Errorf("old %v: the merged finding has %q", old, got)
		}
		if is := scanList(t, s)[0]; is.Ref != dst.Dir || is.Fresh != 0 {
			t.Errorf("old %v: the issue after it %+v", old, is)
		}
	}
}

// A withdrawn finding takes no host, a director's neither. One withdrawn by
// hand as a duplicate has not given its text to the other finding.
func TestAddScanAssetsWithdrawn(t *testing.T) {
	s, _ := withEngagement(t)
	other, err := s.CreateFinding(eng, "Other", alice)
	if err != nil {
		t.Fatal(err)
	}
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	fd := draftScans(t, s, id)[0].Ref
	importScan(t, s, nessusFile(2, "10"))
	if err := s.Withdraw(eng, fd, WithdrawAs{Type: workflow.Duplicate, DuplicateOf: other.Dir}, "merged into F-001", uDora, nil); err != nil {
		t.Fatal(err)
	}
	for _, u := range []config.User{bPen, bDir} {
		if why := addOne(t, s, id, u); why != "F-002 is withdrawn" || scanList(t, s)[0].Fresh != 1 {
			t.Errorf("%s: %q, %+v", u.Username, why, scanList(t, s)[0])
		}
	}
	if got := assetHosts(t, s, fd) + assetHosts(t, s, other.Dir); got != "host-0 192.0.2.0" {
		t.Errorf("the assets %q", got)
	}
	if err := s.Transition(eng, fd, workflow.Revise, "", uDora); err != nil {
		t.Fatal(err)
	}
	if why := addOne(t, s, id, bPen); why != "" {
		t.Errorf("restored: %q", why)
	}
}

// Over a limit nothing is written and the new assets stay new.
func TestAddScanAssetsTooMany(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(4999, "10"))
	importScan(t, s, strings.NewReplacer(`"host-ip"`, `"host-ip"`, "host-", "#", "internal", strings.Repeat("'", 74)).Replace(nessusFile(2499, "20")))
	l := scanList(t, s)
	fd := draftScans(t, s, l[0].ID, l[1].ID)
	importScan(t, s, nessusFile(5001, "10"))
	importScan(t, s, strings.NewReplacer(`"host-ip"`, `"host-ip"`, "host-", "#x", "internal", strings.Repeat("'", 74)).Replace(nessusFile(2500, "20")))
	for i, want := range []string{"more than 5,000 assets", "too much text in the assets"} {
		was := findingFile(t, dir, fd[i].Ref)
		if why := addOne(t, s, l[i].ID, bPen); why != want || findingFile(t, dir, fd[i].Ref) != was || scanList(t, s)[i].Fresh == 0 {
			t.Errorf("%q, want %q, %+v", why, want, scanList(t, s)[i])
		}
	}
}

func TestSimpleAddScanAssets(t *testing.T) {
	s, _ := newSimpleStore(t)
	importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	got, err := s.DraftScanIssues(eng, []int64{id}, sAnna)
	if err != nil || got[0].Err != nil {
		t.Fatal(got, err)
	}
	importScan(t, s, nessusFile(2, "10"))
	if why := addOne(t, s, id, sBen); why != "" {
		t.Fatal(why)
	}
	if err := s.Transition(eng, got[0].Ref, workflow.Complete, "", sBen); err != nil {
		t.Fatal(err)
	}
	importScan(t, s, nessusFile(3, "10"))
	if why := addOne(t, s, id, sAnna); why != "" {
		t.Fatal(why)
	}
	if f := load(t, s, got[0].Ref); f.F.Meta.Status != "complete" || len(f.F.Meta.Assets) != 3 {
		t.Errorf("%+v", f.F.Meta)
	}
}

// skipScans skips or unskips ids and returns what each gave: "" or why not.
func skipScans(t *testing.T, s *Store, skip bool, ids ...int64) string {
	t.Helper()
	got, err := s.SkipScanIssues(eng, ids, skip)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, g := range got {
		why := "ok"
		if g.Err != nil {
			why = g.Err.Error()
		}
		out = append(out, fmt.Sprint(g.ID, " ", why))
	}
	return strings.Join(out, ", ")
}

func TestSkipScanIssues(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(2, "10", "20", "30"))
	l := scanList(t, s)
	a, b, c := l[0].ID, l[1].ID, l[2].ID
	folder := draftScans(t, s, b)[0].Ref
	was := findingFile(t, dir, folder)
	if got, want := skipScans(t, s, true, a, b, 999, a), fmt.Sprintf("%d ok, %d F-001 already, 999 unknown issue", a, b); got != want {
		t.Errorf("skip: %s, want %s", got, want)
	}
	if got, want := skipScans(t, s, true, a), fmt.Sprintf("%d skipped already", a); got != want {
		t.Errorf("skip again: %s, want %s", got, want)
	}
	if got, want := skipScans(t, s, false, c), fmt.Sprintf("%d not skipped", c); got != want {
		t.Errorf("unskip a new one: %s, want %s", got, want)
	}
	// the next file leaves it skipped, with its new hosts
	importScan(t, s, nessusFile(5, "10"))
	if is := scanList(t, s)[0]; is.State != "skipped" || is.Assets != 5 || is.Fresh != 0 {
		t.Errorf("after the next file: %+v", is)
	}
	if got, want := skipScans(t, s, false, a), fmt.Sprintf("%d ok", a); got != want || scanList(t, s)[0].State != "new" {
		t.Errorf("unskip: %s, want %s", got, want)
	}
	// a skipped one can be a draft
	skipScans(t, s, true, a)
	draftScans(t, s, a)
	if findingFile(t, dir, folder) != was {
		t.Error("a finding changed")
	}
	// one whose finding is gone reads new, so it can be skipped
	dropFinding(t, dir, folder)
	if got, want := skipScans(t, s, true, b), fmt.Sprintf("%d ok", b); got != want {
		t.Errorf("skip of one whose finding is gone: %s, want %s", got, want)
	}
	if is := scanList(t, s)[1]; is.State != "skipped" || is.Ref != "" || is.Fresh != 0 {
		t.Errorf("it is %+v", is)
	}
	if _, err := s.SkipScanIssues(eng, nil, true); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("none: %v", err)
	}
	if _, err := s.SkipScanIssues("nope", []int64{a}, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement: %v", err)
	}
}

// scanAudit are the audit log's lines on scans, the newest first.
func scanAudit(t *testing.T, s *Store) (out []string) {
	t.Helper()
	l, err := s.DB().AuditLog(50)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range l {
		if strings.HasPrefix(e.Action, "eng.scan_") {
			out = append(out, e.Action+" "+e.Actor+" "+e.Target+" "+e.Detail)
		}
	}
	return out
}

// Who imported a file or a director takes it back, the newest first; a draft
// made of it stays.
func TestRemoveScan(t *testing.T) {
	s, dir := withEngagement(t)
	first := importScan(t, s, nessusFile(1, "10"))
	second := importScan(t, s, nessusFile(3, "10", "20", "30", "40"))
	l := scanList(t, s)
	folder := draftScans(t, s, l[1].ID)[0].Ref
	was := findingFile(t, dir, folder)
	gone := draftScans(t, s, l[2].ID)[0].Ref
	skipScans(t, s, true, l[3].ID)

	var denied *workflow.Denied
	if err := s.RemoveScan(eng, second.ID, bRev); !errors.As(err, &denied) || s.CanRemoveScan(bRev, eng, second) {
		t.Errorf("bob on alice's import: %v", err)
	}
	if err := s.RemoveScan(eng, first.ID, bPen); !errors.Is(err, ErrScanNotNewest) {
		t.Errorf("the older import: %v", err)
	}
	for name, err := range map[string]error{"import": s.RemoveScan(eng, 999, bDir), "engagement": s.RemoveScan("nope", second.ID, bDir)} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("an unknown %s: %v", name, err)
		}
	}
	if len(scanList(t, s)) != 4 || len(scanAudit(t, s)) != 2 {
		t.Fatalf("a refused removal changed something: %+v, %v", scanList(t, s), scanAudit(t, s))
	}

	dropFinding(t, dir, gone) // its issue reads new, so it goes too
	if !s.CanRemoveScan(bPen, eng, second) {
		t.Error("alice cannot remove her import")
	}
	if err := s.RemoveScan(eng, second.ID, bPen); err != nil {
		t.Fatal(err)
	}
	l = scanList(t, s)
	if len(l) != 2 || l[0].State != "new" || l[0].Assets != 1 || l[1].Ref != folder || l[1].Assets != 3 {
		t.Errorf("after it: %+v", l)
	}
	if findingFile(t, dir, folder) != was {
		t.Error("the draft changed")
	}
	if !s.CanRemoveScan(bDir, eng, first) {
		t.Error("a director cannot remove alice's import")
	}
	if err := s.RemoveScan(eng, first.ID, bDir); err != nil {
		t.Fatal(err)
	}
	if l, err := s.ScanImports(eng, uDora); err != nil || len(l) != 0 || len(scanList(t, s)) != 1 {
		t.Errorf("both removed: %+v, %v", l, err)
	}
	want := []string{"eng.scan_remove dora acme nessus · 1 issues · 1 assets", "eng.scan_remove alice acme nessus · 4 issues · 12 assets"}
	if got := scanAudit(t, s); len(got) != 4 || !strings.Contains(strings.Join(got, "\n"), strings.ReplaceAll(strings.Join(want, "\n"), "acme", eng)) {
		t.Errorf("the audit log:\n%s", strings.Join(got, "\n"))
	}
}

// In the simple workflow everyone may remove an import.
func TestSimpleRemoveScan(t *testing.T) {
	s, _ := newSimpleStore(t)
	im, err := s.ImportScan(context.Background(), eng, "a.nessus", strings.NewReader(nessusFile(1, "10")), sAnna, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := skipScans(t, s, true, scanList(t, s)[0].ID); !strings.HasSuffix(got, " ok") {
		t.Errorf("skip: %s", got)
	}
	if !s.CanRemoveScan(sBen, eng, im) {
		t.Error("ben cannot remove anna's import")
	}
	if err := s.RemoveScan(eng, im.ID, sBen); err != nil || len(scanList(t, s)) != 0 {
		t.Errorf("removed by ben: %v", err)
	}
}

// unread is a file nobody may read.
type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) { u.t.Error("the file is read"); return 0, io.EOF }

func TestImportScanArchived(t *testing.T) {
	s, _ := withEngagement(t)
	im := importScan(t, s, nessusFile(1, "10"))
	id := scanList(t, s)[0].ID
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SkipScanIssues(eng, []int64{id}, true); !errors.Is(err, ErrArchived) || len(got) != 0 {
		t.Errorf("skip: %+v, %v", got, err)
	}
	if err := s.RemoveScan(eng, im.ID, bDir); !errors.Is(err, ErrArchived) {
		t.Errorf("remove: %v", err)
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
	if l := scanList(t, s); len(l) != 1 || l[0].State != "new" {
		t.Errorf("the list: %+v", l)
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

// A SARIF file names its tool. That is text of the file: it is for the page,
// not for the log and the audit log.
func TestScanLogTool(t *testing.T) {
	s, _ := withEngagement(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	im := importScan(t, s, `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Marker"}},"results":[{"ruleId":"r"}]}]}`)
	if err := s.RemoveScan(eng, im.ID, bPen); err != nil {
		t.Fatal(err)
	}
	if in := out.With("scan imported"); im.Tool != "sarif:Marker" || len(in) != 1 || in[0].Str("tool") != "sarif" || strings.Contains(out.Text(), "Marker") {
		t.Errorf("%s\n%s", im.Tool, out.Text())
	}
	l, err := s.DB().AuditLog(2)
	if err != nil || len(l) != 2 || l[0].Detail != "sarif · 1 issues · 0 assets" || l[1].Detail != l[0].Detail {
		t.Errorf("the audit log %+v, %v", l, err)
	}
}

// Who may not see an engagement reads nothing of its scans.
func TestScansAskWho(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(1, "10"))
	is := scanList(t, s)[0]
	reads := map[string]func(u config.User) error{
		"ScanImports": func(u config.User) error { _, err := s.ScanImports(eng, u); return err },
		"ScanIssues":  func(u config.User) error { _, err := s.ScanIssues(eng, u); return err },
		"ScanIssue":   func(u config.User) error { _, _, err := s.ScanIssue(eng, is.ID, 1, u); return err },
		"ScanNotSeen": func(u config.User) error { _, _, err := s.ScanNotSeen(eng, is, u); return err },
	}
	outside := config.User{Username: "zoe", Role: "pentester"}
	for name, read := range reads {
		if err := read(uDora); err != nil {
			t.Errorf("%s as the director: %v", name, err)
		}
		if err := read(outside); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s as who is not on the team: %v", name, err)
		}
	}
}

// The list of an issue's assets can be cut; the count is of all.
func TestScanIssueAssets(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(5, "10"))
	is, as, err := s.ScanIssue(eng, scanList(t, s)[0].ID, 2, uDora)
	if err != nil || len(as) != 2 || is.Assets != 5 || is.Description != "About 10" {
		t.Errorf("%+v, %+v, %v", is, as, err)
	}
	if _, _, err := s.ScanIssue(eng, 999, 2, uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown issue: %v", err)
	}
	if !bytes.Contains([]byte(is.Evidence), []byte("Out 10")) {
		t.Errorf("evidence %q", is.Evidence)
	}
}
