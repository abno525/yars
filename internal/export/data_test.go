package export

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/refs"
)

// dataOf is the data file of in.
func dataOf(t *testing.T, format string, in Input) Result {
	t.Helper()
	res, err := Data(context.Background(), format, in)
	if err != nil {
		t.Fatalf("%s: %v", format, err)
	}
	return res
}

// csvOf is the header of in's CSV and its rows by finding ID, each by column.
func csvOf(t *testing.T, in Input) (header, ids []string, rows map[string]map[string]string) {
	t.Helper()
	all, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(dataOf(t, "csv", in).Data, []byte("\xEF\xBB\xBF")))).ReadAll()
	if err != nil || len(all) == 0 {
		t.Fatalf("%d lines: %v", len(all), err)
	}
	rows = map[string]map[string]string{}
	for _, l := range all[1:] {
		row := map[string]string{}
		for i, name := range all[0] {
			row[name] = l[i]
		}
		ids = append(ids, row["id"])
		rows[row["id"]] = row
	}
	return all[0], ids, rows
}

// sarifFile is what the tests read of a SARIF file.
type sarifFile struct {
	Schema  string `json:"$schema"`
	Version string
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name, InformationURI string
				Rules                []sarifTestRule
			}
		}
		Taxonomies []struct {
			Name string
			Taxa []struct{ ID, HelpURI string }
		}
		Results []sarifTestResult
	}
}

type sarifTestRule struct {
	ID               string
	ShortDescription struct{ Text string }
	Help             *struct{ Text, Markdown string }
	Properties       map[string]any
	Relationships    []struct {
		Target struct {
			ID            string
			ToolComponent struct {
				Name  string
				Index *int
			}
		}
	}
}

type sarifTestResult struct {
	RuleID              string
	RuleIndex           *int
	Level, Kind         string
	Message             struct{ Text string }
	PartialFingerprints map[string]string
	Locations           []struct {
		PhysicalLocation *struct {
			ArtifactLocation struct{ URI string }
		}
		LogicalLocations []struct{ Name, Kind string }
	}
	Suppressions []struct{ Kind, Status string }
}

// sarifOf is in's SARIF file, its one run's rules and its results.
func sarifOf(t *testing.T, in Input) (s sarifFile, rules []sarifTestRule, results []sarifTestResult) {
	t.Helper()
	b := dataOf(t, "sarif", in).Data
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if len(s.Runs) != 1 {
		t.Fatalf("%d runs", len(s.Runs))
	}
	return s, s.Runs[0].Tool.Driver.Rules, s.Runs[0].Results
}

func TestCSVFixedColumns(t *testing.T) {
	in := input(t)
	low, high := in.Findings[0], in.Findings[1]
	high.Meta.Status = "complete"
	high.Meta.Assets = []finding.Asset{{Host: " app.example ", Port: "443", URL: "https://app.example/login", Note: "secretnote"}, {Host: "10.0.0.5"}, {Note: "secretnote"}}
	high.Meta.References = finding.NewReferences("CWE-89", "see below", "A03:2021", "CVE-2024-3094")
	low.Meta.RetestResult = "fixed" // it is no copy: nothing was retested
	open := mk(t, "F-004", "Open", "info", "complete", nil)
	open.Meta.Retest = &finding.Retest{Source: "old/F-004-open"}
	in.Findings = append(in.Findings, open)
	header, ids, rows := csvOf(t, in)
	want := append([]string{"engagement", "id", "title", "status", "severity", "cvss_score", "cvss_vector", "severity_reason", "retest_result", "assets", "references"}, in.Cfg.DetailsRows...)
	if !slices.Equal(header, want) {
		t.Errorf("header %q, want %q", header, want)
	}
	if strings.Join(ids, " ") != "F-001 F-003 F-002 F-004" {
		t.Errorf("order %v", ids)
	}
	for _, c := range []struct{ id, column, want string }{
		{"F-001", "engagement", "acme"}, {"F-001", "title", "SQL injection"}, {"F-001", "status", "complete"}, {"F-001", "severity", "high"},
		{"F-001", "cvss_score", "7.4"}, {"F-001", "cvss_vector", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"}, {"F-001", "severity_reason", ""},
		{"F-001", "assets", "app.example:443 (https://app.example/login); 10.0.0.5"}, {"F-001", "references", "CWE-89; A03:2021; CVE-2024-3094"},
		{"F-001", "Location", "https://x/login param user"}, {"F-001", "retest_result", ""},
		{"F-003", "retest_result", "not_fixed"}, {"F-004", "retest_result", ""},
		{"F-002", "cvss_score", ""}, {"F-002", "cvss_vector", ""}, {"F-002", "severity_reason", ""}, {"F-002", "retest_result", ""}, {"F-002", "assets", ""}, {"F-002", "references", ""},
	} {
		if got := rows[c.id][c.column]; got != c.want {
			t.Errorf("%s %s: %q, want %q", c.id, c.column, got, c.want)
		}
	}
	if b := dataOf(t, "csv", in).Data; bytes.Contains(b, []byte("secretnote")) || bytes.Contains(b, []byte("see below")) {
		t.Errorf("a note is in the file:\n%s", b)
	}
}

// No cell starts a formula in a spreadsheet, also in one that splits lines at a
// semicolon; other text stays as it is.
func TestCSVFormulaGuard(t *testing.T) {
	in := input(t)
	in.Cfg.DetailsRows = []string{"=cmd", "Location"}
	f := in.Findings[0]
	in.Findings = []*finding.Finding{f}
	f.Meta.Details = map[string]string{"=cmd": "+1"}
	f.Meta.Assets = []finding.Asset{{Host: "a.example"}, {Host: "@evil"}}
	header, _, rows := csvOf(t, in)
	if !slices.Contains(header, "'=cmd") {
		t.Errorf("header %q", header)
	}
	if r := rows["F-002"]; r["'=cmd"] != "'+1" || r["assets"] != "a.example; '@evil" {
		t.Errorf("row %q", r)
	}
	for title, want := range map[string]string{
		`=HYPERLINK("x")`:     `'=HYPERLINK("x")`,
		"\t=1":                "'=1",
		"-1":                  "'-1",
		"＝1":                  "'＝1",
		`x;=HYPERLINK("y")`:   `x;'=HYPERLINK("y")`,
		"x; \t+1":             "x;  '+1",
		`x;"=1"`:              `x;"'=1"`,
		"a=b":                 "a=b",
		"a\r\nb\nc\rd\te\x00": "a b c d e",
		"SQL injection; two":  "SQL injection; two",
	} {
		f.Meta.Title = title
		if _, _, rows := csvOf(t, in); rows["F-002"]["title"] != want {
			t.Errorf("%q: %q, want %q", title, rows["F-002"]["title"], want)
		}
	}
}

func TestCSVBOM(t *testing.T) {
	res := dataOf(t, "csv", input(t))
	if !bytes.HasPrefix(res.Data, []byte("\xEF\xBB\xBFengagement,id,title,status,")) {
		t.Errorf("starts with %q", res.Data[:min(len(res.Data), 40)])
	}
	if n := bytes.Count(res.Data, []byte("\r\n")); n != 4 || bytes.Count(res.Data, []byte("\n")) != 4 || !bytes.HasSuffix(res.Data, []byte("\r\n")) {
		t.Errorf("%d lines end in CRLF:\n%q", n, res.Data)
	}
	if res.Filename != "acme.csv" || res.ContentType != "text/csv; charset=utf-8" {
		t.Errorf("%s %s", res.Filename, res.ContentType)
	}
}

// jsonMap is v as JSON and back.
func jsonMap(t *testing.T, v any) map[string]any {
	t.Helper()
	b, ok := v.([]byte)
	if !ok {
		var err error
		if b, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// findingIn is the finding id of a JSON document.
func findingIn(t *testing.T, doc map[string]any, id string) map[string]any {
	t.Helper()
	fs, _ := doc["findings"].([]any)
	for _, f := range fs {
		if m, _ := f.(map[string]any); m["id"] == id {
			return m
		}
	}
	t.Fatalf("no finding %s in %v", id, doc)
	return nil
}

// The JSON file is what a script reads, with the version of its form.
func TestJSONIsScriptInput(t *testing.T) {
	in := input(t)
	in.Findings[1].Meta.Assets = []finding.Asset{{Host: "app.example", Port: "443", Note: "behind the VPN"}}
	in.Findings[1].Meta.References = finding.NewReferences("CWE-89")
	in.Report = []ReportText{{Name: "Executive summary", Body: "**Two** issues."}}
	res := dataOf(t, "json", in)
	got := jsonMap(t, res.Data)
	if got["version"] != 1.0 {
		t.Errorf("version %v", got["version"])
	}
	high, low := findingIn(t, got, "F-001"), findingIn(t, got, "F-002")
	if a, _ := high["assets"].([]any); len(a) != 1 || !reflect.DeepEqual(a[0], map[string]any{"host": "app.example", "port": "443", "note": "behind the VPN"}) || high["cvss_score"] != 7.4 {
		t.Errorf("F-001: assets %v, score %v", high["assets"], high["cvss_score"])
	}
	if a, ok := low["assets"].([]any); !ok || len(a) != 0 {
		t.Errorf("F-002: assets %v", low["assets"])
	}
	if s, ok := low["cvss_score"]; !ok || s != nil {
		t.Errorf("F-002: score %v, there: %v", s, ok)
	}
	if r, _ := high["references"].([]any); len(r) != 1 || r[0].(map[string]any)["id"] != "CWE-89" {
		t.Errorf("F-001: references %v", high["references"])
	}
	delete(got, "version")
	if want := jsonMap(t, stdinDoc(in, scriptDocs(in))); !reflect.DeepEqual(got, want) {
		t.Errorf("the file\n%v\na script's input\n%v", got, want)
	}
	if res.Filename != "acme.json" || res.ContentType != "application/json" {
		t.Errorf("%s %s", res.Filename, res.ContentType)
	}
}

// A script reads each finding's assets and score, and the severity the report
// shows; its input has no version.
func TestScriptInputHasAssetsAndScore(t *testing.T) {
	r, edir := runner(t, "")
	out := filepath.Join(t.TempDir(), "in.json")
	writeFile(t, edir, "dump.sh", "#!/bin/sh\ncat > "+out+"\necho ok\n", 0o755)
	in := input(t)
	in.Findings[1].Meta.Severity = "low" // without a reason: the rating counts
	in.Findings[1].Meta.Assets = []finding.Asset{{Host: "app.example"}}
	if _, err := r.Run(context.Background(), Exporter{ID: "d", Type: "script", Script: "dump.sh", Extension: "txt"}, in); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got := jsonMap(t, b)
	if _, ok := got["version"]; ok {
		t.Error("a script's input has a version")
	}
	f := findingIn(t, got, "F-001")
	if a, _ := f["assets"].([]any); len(a) != 1 || f["cvss_score"] != 7.4 || f["severity"] != "high" {
		t.Errorf("assets %v, score %v, severity %v", f["assets"], f["cvss_score"], f["severity"])
	}
}

// Every format has the severity the report shows: the team's with its reason,
// else the rating, whatever the file has.
func TestDataSeverityOverride(t *testing.T) {
	for name, c := range map[string]struct {
		sev, reason string // as stored
		want, why   string
		level       string
		score       any // SARIF's security-severity
	}{
		"an override":             {"critical", " the whole \r\n customer base ", "critical", "the whole \n customer base", "error", nil},
		"stale, without a reason": {"low", "", "high", "", "error", "7.4"},
		"a reason for the rating": {"high", "left over", "high", "", "error", "7.4"},
	} {
		in := input(t)
		f := in.Findings[1]
		f.Meta.Severity, f.Meta.SeverityReason = c.sev, c.reason
		_, _, rows := csvOf(t, in)
		if r := rows["F-001"]; r["severity"] != c.want || r["cvss_score"] != "7.4" || r["severity_reason"] != strings.ReplaceAll(c.why, "\n", " ") {
			t.Errorf("%s, CSV: %q", name, r)
		}
		j := findingIn(t, jsonMap(t, dataOf(t, "json", in).Data), "F-001")
		if why, has := j["severity_reason"]; j["severity"] != c.want || has != (c.why != "") || has && why != c.why {
			t.Errorf("%s, JSON: %v, reason %v", name, j["severity"], j["severity_reason"])
		}
		_, rules, results := sarifOf(t, in)
		p := rules[0].Properties
		if why, has := p["severity_reason"]; p["severity"] != c.want || has != (c.why != "") || has && why != c.why || p["security-severity"] != c.score || p["cvss"] != f.Meta.CVSS {
			t.Errorf("%s, SARIF: %v", name, p)
		}
		if results[0].Level != c.level {
			t.Errorf("%s, SARIF: level %s", name, results[0].Level)
		}
		if f.Meta.Severity != c.sev || f.Meta.SeverityReason != c.reason {
			t.Errorf("%s: the finding was changed: %+v", name, f.Meta)
		}
	}
}

func TestSARIFShape(t *testing.T) {
	in := input(t)
	in.Findings[1].Meta.Assets = []finding.Asset{
		{URL: "https://app.acme.example/a b"}, {URL: "https://app.acme.example/?q[]=a b|100%&r=%20ő"}, {URL: "app/login"},
		{Host: "10.0.0.5", Port: "443", Note: "secretnote"}, {Host: "app.acme.example", URL: "https://app.acme.example/"},
		{URL: "https://app.acme.example/x", Port: "8443"}, {Note: "secretnote"},
	}
	s, rules, results := sarifOf(t, in)
	if s.Version != "2.1.0" || s.Schema != "https://json.schemastore.org/sarif-2.1.0.json" || len(rules) != 3 || len(results) != 3 {
		t.Fatalf("version %s, schema %s, %d rules, %d results", s.Version, s.Schema, len(rules), len(results))
	}
	if d := s.Runs[0].Tool.Driver; d.Name != "YARS" || d.InformationURI != "https://github.com/abno525/yars" {
		t.Errorf("tool %s %s", d.Name, d.InformationURI)
	}
	r := rules[0]
	if r.ID != "F-001" || r.ShortDescription.Text != "SQL injection" || r.Properties["security-severity"] != "7.4" || r.Properties["cvss"] == nil || r.Properties["severity"] != "high" {
		t.Errorf("rule %+v", r)
	}
	if r.Help == nil || !strings.HasPrefix(r.Help.Markdown, "## Description\n\nLogin form.") || !strings.Contains(r.Help.Markdown, "\n\n## Impact\n\nDB read | all rows.") || r.Help.Text != r.Help.Markdown {
		t.Errorf("help %+v", r.Help)
	}
	if rules[1].ID != "F-003" || rules[1].Help != nil { // no section has text
		t.Errorf("F-003: %+v", rules[1])
	}
	res := results[0]
	if res.RuleID != "F-001" || res.RuleIndex == nil || *res.RuleIndex != 0 || res.Message.Text != "SQL injection" || res.PartialFingerprints["yars/v1"] != "acme/F-001" {
		t.Errorf("result %+v", res)
	}
	if i := results[2].RuleIndex; i == nil || *i != 2 || results[2].RuleID != "F-002" {
		t.Errorf("the last result %+v", results[2])
	}
	var at []string
	for _, l := range res.Locations {
		var parts []string
		if l.PhysicalLocation != nil {
			parts = append(parts, l.PhysicalLocation.ArtifactLocation.URI)
		}
		for _, n := range l.LogicalLocations {
			parts = append(parts, n.Kind+"="+n.Name)
		}
		at = append(at, strings.Join(parts, " "))
	}
	want := []string{"https://app.acme.example/a%20b", "https://app.acme.example/?q%5B%5D=a%20b%7C100%25&r=%20%C5%91", "url=app/login",
		"host=10.0.0.5:443", "https://app.acme.example/ host=app.acme.example", "https://app.acme.example/x url=https://app.acme.example/x (:8443)"}
	if !slices.Equal(at, want) {
		t.Errorf("locations\n%s\nwant\n%s", strings.Join(at, "\n"), strings.Join(want, "\n"))
	}
	f := dataOf(t, "sarif", in)
	if f.Filename != "acme.sarif" || f.ContentType != "application/sarif+json" || bytes.Contains(f.Data, []byte("secretnote")) {
		t.Errorf("%s %s\n%s", f.Filename, f.ContentType, f.Data)
	}
	if bytes.Contains(f.Data, []byte("null")) {
		t.Errorf("a null in the file:\n%s", f.Data)
	}
}

// An address in the file is a valid URI, whatever was typed. One whose host no
// URI can have is no address.
func TestWholeURL(t *testing.T) {
	for typed, want := range map[string]string{
		"https://x.example/a[1]":              "https://x.example/a%5B1%5D",
		"https://x.example/a%5b1]/%2F?q=[]#b": "https://x.example/a%5b1%5D/%2F?q=%5B%5D#b",
		"https://x.example/#a[1]":             "https://x.example/#a%5B1%5D",
		"https://x.example/#/a?b=c#d":         "https://x.example/#/a?b=c%23d",
		"https://x.example/{id}/ő|":           "https://x.example/%7Bid%7D/%C5%91%7C",
		"https://x.example/a;b=(1)'*!,$&+:@~": "https://x.example/a;b=(1)'*!,$&+:@~",
		"https://[2001:db8::1]:8443/a":        "https://[2001:db8::1]:8443/a",
		"https://ő.example/":                  "https://%C5%91.example/",
		"https://<tenant>.example.com/x":      "",
		`https://"x".example/`:                "",
		"https://a]b.example/":                "",
		"https://[fe80::1%25eth0]/":           "", // a URI has no zone
		"app/login":                           "",
	} {
		if got := wholeURL(typed); got != want {
			t.Errorf("%s: %q, want %q", typed, got, want)
		}
	}
	in := input(t)
	in.Findings[1].Meta.Assets = []finding.Asset{{URL: "https://<tenant>.example.com/x"}}
	_, _, results := sarifOf(t, in)
	if l := results[0].Locations; len(l) != 1 || l[0].PhysicalLocation != nil || len(l[0].LogicalLocations) != 1 || l[0].LogicalLocations[0].Kind != "url" || l[0].LogicalLocations[0].Name != "https://<tenant>.example.com/x" {
		t.Errorf("a placeholder as the host: %+v", l)
	}
}

// In a retest an asset that is fixed is no place where the problem is; the CSV
// says how each ended. A result outside a retest, or one YARS does not know,
// counts for nothing.
func TestDataAssetResults(t *testing.T) {
	assets := []finding.Asset{{Host: "a.example", Result: "fixed"}, {Host: "b.example", Port: "443", URL: "https://b.example/", Result: "not_fixed"}, {Host: "c.example", Result: "maybe"}, {Host: "d.example"}}
	const all, plain = "a.example b.example:443 c.example d.example", "a.example; b.example:443 (https://b.example/); c.example; d.example"
	const each = "a.example: fixed; b.example:443 (https://b.example/): not_fixed; c.example; d.example"
	for result, want := range map[string][2]string{
		"partially_fixed": {"b.example:443 c.example d.example", each},
		"risk_accepted":   {"b.example:443 c.example d.example", each},
		"":                {"b.example:443 c.example d.example", each},
		"fixed":           {all, each}, // the places that passed
		"no copy":         {all, plain},
	} {
		in := input(t)
		f := in.Findings[2]
		in.Findings = []*finding.Finding{f}
		f.Meta.Assets, f.Meta.Retest.Result = assets, result
		if result == "no copy" {
			f.Meta.Retest = nil
		}
		_, _, results := sarifOf(t, in)
		var hosts []string
		for _, l := range results[0].Locations {
			hosts = append(hosts, l.LogicalLocations[0].Name)
		}
		if got := strings.Join(hosts, " "); got != want[0] {
			t.Errorf("%q, SARIF: %s, want %s", result, got, want[0])
		}
		if _, _, rows := csvOf(t, in); rows[f.Meta.ID]["assets"] != want[1] {
			t.Errorf("%q, CSV: %s, want %s", result, rows[f.Meta.ID]["assets"], want[1])
		}
		wantJSON := []any{"fixed", "not_fixed", nil, nil}
		if result == "no copy" {
			wantJSON = []any{nil, nil, nil, nil}
		}
		var inJSON []any
		for _, a := range findingIn(t, jsonMap(t, dataOf(t, "json", in).Data), f.Meta.ID)["assets"].([]any) {
			inJSON = append(inJSON, a.(map[string]any)["result"])
		}
		if !reflect.DeepEqual(inJSON, wantJSON) || assets[2].Result != "maybe" {
			t.Errorf("%q, JSON: %v, want %v; the finding has %v", result, inJSON, wantJSON, assets)
		}
	}
}

// A finding's CWE and OWASP IDs are taxa its rule points at, all its IDs are
// tags. Other text among them is left out, as is a taxonomy nothing uses.
func TestSARIFReferences(t *testing.T) {
	in := input(t)
	in.Findings[1].Meta.References = finding.NewReferences("CWE-89", "A03:2021", "CVE-2024-3094", "see below")
	in.Findings[0].Meta.References = finding.NewReferences("CWE-1004", "CWE-89")
	s, rules, _ := sarifOf(t, in)
	var got []string
	for _, x := range s.Runs[0].Taxonomies {
		for _, y := range x.Taxa {
			r, _ := refs.Of(y.ID)
			if y.HelpURI != r.URL {
				t.Errorf("%s leads to %q, not %q", y.ID, y.HelpURI, r.URL)
			}
			got = append(got, x.Name+" "+y.ID)
		}
	}
	if strings.Join(got, ", ") != "CWE CWE-89, CWE CWE-1004, OWASP A03:2021" {
		t.Errorf("taxa %v", got)
	}
	for i, want := range []struct{ tags, targets string }{
		{"security external/cwe/cwe-089 A03:2021 CVE-2024-3094", "CWE/CWE-89 OWASP/A03:2021"},
		{"security", ""},
		{"security external/cwe/cwe-1004 external/cwe/cwe-089", "CWE/CWE-1004 CWE/CWE-89"},
	} {
		var tags, targets []string
		for _, x := range rules[i].Properties["tags"].([]any) {
			tags = append(tags, x.(string))
		}
		for _, x := range rules[i].Relationships {
			c := x.Target.ToolComponent
			if c.Index == nil || s.Runs[0].Taxonomies[*c.Index].Name != c.Name {
				t.Errorf("%s: %s is not at its index", rules[i].ID, c.Name)
			}
			targets = append(targets, c.Name+"/"+x.Target.ID)
		}
		if strings.Join(tags, " ") != want.tags || strings.Join(targets, " ") != want.targets {
			t.Errorf("%s: tags %v, targets %v", rules[i].ID, tags, targets)
		}
	}
	if s, _, _ := sarifOf(t, input(t)); s.Runs[0].Taxonomies != nil {
		t.Errorf("without references: %+v", s.Runs[0].Taxonomies)
	}
}

func TestSARIFLevels(t *testing.T) {
	in := input(t)
	in.Findings = nil
	want := map[string]string{}
	for i, c := range [][2]string{{"critical", "error"}, {"high", "error"}, {"medium", "warning"}, {"low", "note"}, {"info", "note"}, {"urgent", "warning"}} {
		f := mk(t, "F-00"+string(rune('1'+i)), c[0], c[0], "complete", nil)
		in.Findings = append(in.Findings, f)
		want[f.Meta.ID] = c[1]
	}
	_, _, results := sarifOf(t, in)
	for _, r := range results {
		if r.Level != want[r.RuleID] || r.Kind != "fail" {
			t.Errorf("%s: %s %s, want %s", r.Message.Text, r.Kind, r.Level, want[r.RuleID])
		}
	}
	if len(results) != len(want) {
		t.Errorf("%d results", len(results))
	}
}

// A retested finding's result says how it ended: only one that is still there
// is a failure, and one whose risk the client accepted is suppressed.
func TestSARIFRetestKinds(t *testing.T) {
	for result, want := range map[string]string{
		"fixed": "pass none", "partially_fixed": "fail warning", "not_fixed": "fail warning", "risk_accepted": "fail warning external accepted",
		"not_retested": "open none", "": "open none", "maybe": "open none", "no copy": "fail warning",
	} {
		in := input(t)
		f := in.Findings[2]
		in.Findings = []*finding.Finding{f}
		f.Meta.Retest.Result = result
		if result == "no copy" {
			f.Meta.Retest = nil
		}
		_, _, results := sarifOf(t, in)
		got := results[0].Kind + " " + results[0].Level
		for _, s := range results[0].Suppressions {
			got += " " + s.Kind + " " + s.Status
		}
		if got != want {
			t.Errorf("%q: %s, want %s", result, got, want)
		}
	}
}

// A data destination is a file with a format and nothing else. Run makes what
// Data makes.
func TestParseDataFormat(t *testing.T) {
	e, err := Parse("sarif.yaml", []byte("name: SARIF\ntype: data\nformat: sarif\n"))
	if err != nil || e.ID != "sarif" || !slices.Equal(e.Statuses, []string{"complete"}) || e.Marks() || e.Service() || e.adminPart() != "" {
		t.Fatalf("%+v %v", e, err)
	}
	for body, want := range map[string]string{
		"type: data\nformat: xml\n":                                  `unknown data format "xml" (csv, json or sarif)`,
		"type: data\n":                                               `unknown data format "" (csv, json or sarif)`,
		"type: data\nformat: csv\ntemplate: x.docx\n":                "data exporter takes format only",
		"type: data\nformat: csv\nscript: x.sh\n":                    "data exporter takes format only",
		"type: data\nformat: csv\nextension: txt\n":                  "data exporter takes format only",
		"type: data\nformat: csv\nargs: [--toc]\n":                   "data exporter takes format only",
		"type: data\nformat: csv\njira: {project: PEN}\n":            "data exporter takes format only",
		"type: data\nformat: csv\nconfluence: {base_url: https://x}": "data exporter takes format only",
		"type: nope\n": `unknown type "nope" (pandoc, confluence, jira, script or data)`,
	} {
		if _, err := Parse("x.yaml", []byte(body)); err == nil || err.Error() != want {
			t.Errorf("%q: %v, want %s", body, err, want)
		}
	}
	r, _ := runner(t, "")
	res, err := r.Run(context.Background(), e, input(t))
	if want := dataOf(t, "sarif", input(t)); err != nil || res.Filename != want.Filename || !bytes.Equal(res.Data, want.Data) {
		t.Errorf("Run: %s %v\n%s", res.Filename, err, res.Data)
	}
}

func TestDataLimits(t *testing.T) {
	old := dataMax
	t.Cleanup(func() { dataMax = old })
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	late, stop := context.WithTimeout(context.Background(), 0)
	defer stop()
	for _, format := range DataFormats {
		dataMax = old
		if _, err := Data(gone, format, input(t)); err == nil || err.Error() != "export cancelled" {
			t.Errorf("%s, cancelled: %v", format, err)
		}
		if _, err := Data(late, format, input(t)); err == nil || err.Error() != "export timed out" {
			t.Errorf("%s, timed out: %v", format, err)
		}
		dataMax = 100
		if _, err := Data(context.Background(), format, input(t)); err == nil || err.Error() != "export file too large" {
			t.Errorf("%s, too large: %v", format, err)
		}
	}
	if _, err := Data(context.Background(), "xml", input(t)); err == nil || !strings.Contains(err.Error(), `"xml"`) {
		t.Errorf("xml: %v", err)
	}
}
