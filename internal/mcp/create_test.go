package mcp

import (
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
)

// commitCount is how many commits acme's repository has.
func (f *fx) commitCount() int {
	f.t.Helper()
	n, err := strconv.Atoi(strings.TrimSpace(testgit.Run(f.t, filepath.Join(f.dir, "engagements", "acme"), "rev-list", "--count", "HEAD")))
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

// newFinding is a create_finding call for a finding in acme.
func newFinding(kv ...string) map[string]any {
	m := map[string]any{"engagement": "acme", "title": "Open redirect"}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// read is read_finding's answer with the texts of its sections by name.
func (f *fx) read(id any) (m, untrusted map[string]any, sections map[string]string) {
	f.t.Helper()
	text, isErr := f.wire(alice, "read_finding", map[string]any{"engagement": "acme", "finding": id})
	if isErr {
		f.t.Fatal(text)
	}
	m, sections = object(f.t, "read_finding", text), map[string]string{}
	untrusted, _ = m["untrusted"].(map[string]any)
	list, _ := m["sections"].([]any)
	for _, x := range list {
		s, _ := x.(map[string]any)
		theirs, _ := s["untrusted"].(map[string]any)
		name, _ := s["name"].(string)
		body, _ := theirs["body"].(string)
		sections[name] = strings.TrimSpace(body)
	}
	return m, untrusted, sections
}

// One call makes a whole finding, with one commit.
func TestCreateFindingInOneCall(t *testing.T) {
	f := newFx(t)
	before := f.commitCount()
	out := f.ok(alice, "create_finding", newFinding(
		"severity", "critical", "reason", "It is on the login page.",
		"cvss", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", "cvss_reasons", `{"ac": "The victim has to be logged out."}`,
		"details", `{"Location": "/login?next=", "Cause": "The address is not checked."}`,
		"sections", `{"Impact": "An attacker sends users to a page of their own.\n\n### Who\n\nEveryone.", "Description": "The parameter next takes any address."}`,
		"assets", `[{"host": "app.example"}, {"url": "https://app.example/login", "port": "443"}]`,
		"references", `["cwe 601", "A01:2021"]`,
		"reviewers", "bob, dora"))
	if out != `{"ok":true,"id":"F-002","dir":"F-002-open-redirect"}` {
		t.Fatalf("%s", out)
	}
	if got := f.lastCommit(); f.commitCount() != before+1 || !strings.HasSuffix(got, "|F-002: create") {
		t.Errorf("%d commits before, %d after, the last is %q", before, f.commitCount(), got)
	}
	m, un, sections := f.read("F-002")
	if m["severity"] != "critical" || m["cvss"] != "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N" || un["severity_reason"] != "It is on the login page." {
		t.Errorf("severity %v, cvss %v, reason %v", m["severity"], m["cvss"], un["severity_reason"])
	}
	if want := map[string]any{"AC": "The victim has to be logged out."}; !reflect.DeepEqual(un["cvss_reasons"], want) {
		t.Errorf("reasons %v", un["cvss_reasons"])
	}
	if want := map[string]any{"Location": "/login?next=", "Cause": "The address is not checked."}; !reflect.DeepEqual(un["details"], want) {
		t.Errorf("details %v", un["details"])
	}
	if sections["Impact"] != "An attacker sends users to a page of their own.\n\n### Who\n\nEveryone." || sections["Description"] != "The parameter next takes any address." || sections["Remediation"] != "" || len(sections) != 5 {
		t.Errorf("sections %q", sections)
	}
	if want := []any{map[string]any{"host": "app.example"}, map[string]any{"url": "https://app.example/login", "port": "443"}}; !reflect.DeepEqual(un["assets"], want) {
		t.Errorf("assets %v", un["assets"])
	}
	var ids []any
	refs, _ := m["references"].([]any)
	for _, x := range refs {
		r, _ := x.(map[string]any)
		ids = append(ids, r["id"])
	}
	if want := []any{"CWE-601", "A01:2021"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("references %v", m["references"])
	}
	st, _ := m["state"].(map[string]any)
	if names, _ := st["reviewers"].([]any); !reflect.DeepEqual(names, []any{"bob", "dora"}) || st["status"] != "draft" {
		t.Errorf("state %v", st)
	}
}

// A Details row whose first line starts with a tab reads back as it was given.
func TestDetailsRowStartsWithATab(t *testing.T) {
	f := newFx(t)
	want := map[string]any{"Location": "\tGET /login\n\tHost: app.example"}
	f.ok(alice, "create_finding", newFinding("details", `{"Location": "\tGET /login\n\tHost: app.example"}`))
	f.ok(alice, "set_field", map[string]any{"engagement": "acme", "finding": "F-001", "field": "details.Location", "value": want["Location"]})
	for _, id := range []string{"F-001", "F-002"} {
		if _, un, _ := f.read(id); !reflect.DeepEqual(un["details"], want) {
			t.Errorf("%s: details %q", id, un["details"])
		}
	}
}

// Without a vector the severity is the one given, and an argument that is
// empty is left out.
func TestCreateFindingSomeOfIt(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "create_finding", newFinding("severity", "low", "cvss", "", "reason", " ", "cvss_reasons", "", "details", "", "sections", "", "assets", "", "references", "", "reviewers", " , "))
	m, un, sections := f.read("F-002")
	if m["severity"] != "low" || m["cvss"] != "" || len(sections) != 5 || un["severity_reason"] != nil {
		t.Errorf("%v", m)
	}
	// said, not silent: a 3.0 vector is written as a 3.1 one
	out := f.ok(alice, "create_finding", newFinding("cvss", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
	if got := message(t, out); got != "the CVSS:3.0 vector is stored as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("message %q", got)
	}
	if m, _, _ := f.read("F-003"); m["severity"] != "critical" {
		t.Errorf("the rating is not the severity: %v", m["severity"])
	}
}

// What is given goes over what the template has; the rest of it stays.
func TestCreateFindingOverTemplate(t *testing.T) {
	f := newFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	saveTpl(t, f, "sqli", "On {{host}}.")
	if err := f.s.Store.SaveTemplate("sqli", dora.GitAuthor(), func(nf *finding.Finding) (*finding.Finding, error) {
		nf.SetSection("Tools", "sqlmap")
		nf.SetSection(planted, "x")
		nf.SetMeta("details", map[string]string{"Cause": "No bound values.", "Result": "Rows"})
		return nf, nf.SetMeta("cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	}); err != nil {
		t.Fatal(err)
	}
	out := f.ok(alice, "create_finding", newFinding("template", "sqli", "host", "api", "severity", "high", "reason", "Behind a VPN.",
		"details", `{"Location": "/search", "Result": "One row"}`, "sections", `{"Tools": "By hand.", "Remediation": "Bind the values."}`))
	m, un, sections := f.read(object(t, "create", out)["id"])
	if m["severity"] != "high" || m["cvss"] != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" || un["severity_reason"] != "Behind a VPN." {
		t.Errorf("severity %v, cvss %v, reason %v", m["severity"], m["cvss"], un["severity_reason"])
	}
	if want := map[string]any{"Location": "/search", "Cause": "No bound values.", "Result": "One row"}; !reflect.DeepEqual(un["details"], want) {
		t.Errorf("details %v", un["details"])
	}
	if sections["Impact"] != "On api." || sections["Remediation"] != "Bind the values." {
		t.Errorf("sections %q", sections)
	}
	if as, _ := un["assets"].([]any); len(as) != 1 {
		t.Errorf("assets %v", un["assets"])
	}
	if raw := f.ok(alice, "read_finding", map[string]any{"engagement": "acme", "finding": "F-002", "raw": true}); !strings.Contains(raw, "By hand.") || strings.Contains(raw, "sqlmap") {
		t.Errorf("the template's own section: %s", raw)
	}
	// its headings are other people's words
	out, isErr := f.wire(alice, "create_finding", newFinding("template", "sqli", "sections", `{"Tool": "x"}`))
	un, _ = object(t, "create", out)["untrusted"].(map[string]any)
	if !isErr || !strings.Contains(message(t, out), `unknown section "Tool"; valid sections: Description, `) || strings.Contains(message(t, out), planted) || un["detail"] != "Tools\n"+planted {
		t.Errorf("another section: %s", out)
	}
}

// Whatever is refused makes no finding, no commit and spends no number.
func TestCreateFindingRefusedWhole(t *testing.T) {
	f := newFx(t)
	head := f.commitCount()
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	for what, c := range map[string]struct {
		args       map[string]any
		code, says string
	}{
		"a severity that is none":        {newFinding("severity", "urgent"), "invalid", "unknown severity urgent"},
		"a reason alone":                 {newFinding("reason", "x"), "invalid", "reason goes with severity"},
		"a reason without a vector":      {newFinding("severity", "low", "reason", "x"), "invalid", "a reason needs a CVSS vector"},
		"another severity, no reason":    {newFinding("severity", "low", "cvss", vector), "invalid", "severity low needs a reason: the CVSS rating is critical"},
		"no vector":                      {newFinding("cvss", "9.8"), "invalid", "vector"},
		"reasons without a vector":       {newFinding("cvss_reasons", `{"AC": "x"}`), "invalid", "set a CVSS vector first"},
		"a reason for no metric":         {newFinding("cvss", vector, "cvss_reasons", `{"XX": "x"}`), "invalid", "XX is not a CVSS 3.1 base metric"},
		"a metric twice":                 {newFinding("cvss", vector, "cvss_reasons", `{"ac": "a", "AC": "b"}`), "invalid", `cvss_reasons has "AC" twice`},
		"reasons that are no object":     {newFinding("cvss", vector, "cvss_reasons", `["x"]`), "invalid", "cvss_reasons must be a JSON object"},
		"another details row":            {newFinding("details", `{"Colour": "red"}`), "invalid", `unknown details row "Colour"; rows: Location, Cause`},
		"a row that is null":             {newFinding("details", `{"Cause": null}`), "invalid", "details must be a JSON object"},
		"a row that is a number":         {newFinding("details", `{"Cause": 4}`), "invalid", "details must be a JSON object"},
		"another section":                {newFinding("sections", `{"Summary": "x"}`), "invalid", `unknown section "Summary"; valid sections: Description, Impact`},
		"a section twice":                {newFinding("sections", `{"Impact": "a", "Impact": "b"}`), "invalid", `sections has "Impact" twice`},
		"something after the object":     {newFinding("sections", `{"Impact": "a"} x`), "invalid", "sections must be a JSON object"},
		"an object that does not end":    {newFinding("sections", `{"Impact": "a"`), "invalid", "sections must be a JSON object"},
		"a heading in a section":         {newFinding("sections", `{"Description": "a", "Impact": "## b"}`), "invalid", "invalid section body: Impact: level-2 headings"},
		"assets that are no list":        {newFinding("assets", `{"host": "a"}`), "invalid", "assets must be a JSON list"},
		"assets that are null":           {newFinding("assets", `null`), "invalid", "assets must be a JSON list of {host, url, port, note, result}"},
		"an asset with another key":      {newFinding("assets", `[{"host": "a"}, {"hostname": "b"}]`), "invalid", `unknown field "hostname"`},
		"an asset without a host":        {newFinding("assets", `[{"host": "a"}, {}]`), "invalid", "asset 2: a host or URL is required"},
		"an asset with a result":         {newFinding("assets", `[{"host": "a", "result": "fixed"}]`), "invalid", "a new finding is not a retest finding"},
		"references that are no IDs":     {newFinding("references", `["see above"]`), "invalid", "reference 1"},
		"references with a null":         {newFinding("references", `[null]`), "invalid", "references must be a JSON list of IDs"},
		"a reviewer who is nobody":       {newFinding("reviewers", "bob, zed"), "invalid", "zed is not a reviewer, director or lead on this engagement's team"},
		"a pentester as a reviewer":      {newFinding("reviewers", "pen2"), "invalid", "pen2 is not a reviewer, director or lead on this engagement's team"},
		"the author as a reviewer":       {newFinding("reviewers", "alice"), "invalid", "alice wrote this finding"},
		"a title of two lines":           {newFinding("title", "a\nb", "severity", "low"), "invalid", "one line of 1–200 characters"},
		"a template that is not there":   {newFinding("template", "nope", "severity", "low"), "not_found", `unknown template "nope"`},
		"an argument that is no string":  {map[string]any{"engagement": "acme", "title": "x", "sections": map[string]any{"Impact": "x"}}, "invalid", `argument "sections" must be a string`},
		"host and url without template":  {newFinding("host", "api", "severity", "low"), "invalid", "host and url need template"},
		"a finder who is nobody":         {newFinding("found_by", "zed", "severity", "low"), "not_allowed", "zed is not an enabled account"},
		"a finder twice":                 {newFinding("found_by", "bob, bob"), "invalid", "found_by names bob twice"},
		"an engagement that is not here": {map[string]any{"engagement": "nope", "title": "x", "severity": "low"}, "not_found", "not found"},
	} {
		text, isErr := f.wire(alice, "create_finding", c.args)
		refused(t, what, text, isErr, c.code, c.says)
	}
	if got := f.commitCount(); got != head {
		t.Errorf("%d commits, were %d", got, head)
	}
	if out := f.ok(alice, "create_finding", newFinding()); object(t, "create", out)["id"] != "F-002" {
		t.Errorf("the next one: %s", out)
	}
}

// A vector goes over the template's: the reason of a metric that changed goes
// with it, the others stay, and one alone is added to them. The assets replace
// the one of host, which still fills {{host}}.
func TestCreateFindingVectorAndAssetsOverTemplate(t *testing.T) {
	f := newFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	saveTpl(t, f, "sqli", "On {{host}}.")
	if err := f.s.Store.SaveTemplate("sqli", dora.GitAuthor(), func(nf *finding.Finding) (*finding.Finding, error) {
		nf.SetMeta("cvss_reasons", map[string]string{"AC": "old", "PR": "kept"})
		return nf, nf.SetMeta("cvss", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H")
	}); err != nil {
		t.Fatal(err)
	}
	f.ok(alice, "create_finding", newFinding("template", "sqli", "host", "api", "assets", `[{"host": "other"}]`,
		"cvss", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"))
	m, un, sections := f.read("F-002")
	if m["severity"] != "high" || !reflect.DeepEqual(un["cvss_reasons"], map[string]any{"PR": "kept"}) {
		t.Errorf("severity %v, reasons %v", m["severity"], un["cvss_reasons"])
	}
	if !reflect.DeepEqual(un["assets"], []any{map[string]any{"host": "other"}}) || sections["Impact"] != "On api." {
		t.Errorf("assets %v, sections %q", un["assets"], sections)
	}
	f.ok(alice, "create_finding", newFinding("template", "sqli", "cvss_reasons", `{"AC": "new", "UI": "none"}`))
	if _, un, _ := f.read("F-003"); !reflect.DeepEqual(un["cvss_reasons"], map[string]any{"AC": "new", "PR": "kept", "UI": "none"}) {
		t.Errorf("reasons alone %v", un["cvss_reasons"])
	}
}

// Sections that the template does not have come in the configured order, and a
// placeholder in the caller's own text is left as it is.
func TestCreateFindingAddsSectionsInOrder(t *testing.T) {
	f := newFx(t)
	if err := f.s.Store.SaveTemplate("short", dora.GitAuthor(), func(*finding.Finding) (*finding.Finding, error) {
		nf := f.s.Store.NewTemplate("Short")
		nf.Sections = nf.Sections[:1] // Description
		return nf, nil
	}); err != nil {
		t.Fatal(err)
	}
	f.ok(alice, "create_finding", newFinding("template", "short", "host", "api",
		"sections", `{"References": "None.", "Remediation": "Bind the values on {{host}}.", "Impact": "Much."}`))
	_, un, _ := f.read("F-002")
	if un["finding_md"] != nil {
		t.Fatal("the raw file without raw")
	}
	raw := f.ok(alice, "read_finding", map[string]any{"engagement": "acme", "finding": "F-002", "raw": true})
	at := 0
	for _, want := range []string{"## Description", "## Impact", "## Remediation", "on {{host}}.", "## References"} {
		i := strings.Index(raw[at:], want)
		if i < 0 {
			t.Fatalf("%s is not where it belongs:\n%s", want, raw)
		}
		at += i
	}
}

// A reviewer who is disabled while the finding is made: it is made, and the
// answer says so. An error would have the caller make it again.
func TestCreateFindingWithoutItsReviewers(t *testing.T) {
	f := newFx(t)
	logged := serverLog(f.s)
	f.s.Store.OnEvent(func(e store.Event) {
		if e.Kind == store.EventCreated {
			if err := f.s.Store.DB().SetDisabled("bob", true); err != nil {
				t.Error(err)
			}
		}
	})
	ctx := logs.WithRequest(t.Context(), &logs.Request{ID: "0a1b2c3d"})
	text, err := createFinding(f.s, ctx, alice, args(newFinding("cvss", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "reviewers", "bob")))
	if err != nil {
		t.Fatal(err)
	}
	if m := object(t, "create", text); m["ok"] != true || m["id"] != "F-002" {
		t.Errorf("%s", text)
	}
	if got := message(t, text); !strings.HasPrefix(got, "the CVSS:3.0 vector is stored as CVSS:3.1/") || !strings.Contains(got, "; made without its reviewers: bob is not a reviewer") {
		t.Errorf("message %q", got)
	}
	if m, _, _ := f.read("F-002"); m["severity"] != "critical" {
		t.Errorf("the finding: %v", m)
	}
	r, ok := failure(logged, "mcp: a new finding has no reviewers", "create_finding", "alice")
	if !ok || r.Str("req") != "0a1b2c3d" || r.Str("eng") != "acme" || r.Str("finding") != "F-002" {
		t.Errorf("the log: %q", logged.Text())
	}
}

// The simple workflow has no reviewers; the rest is the same.
func TestSimpleCreateFindingInOneCall(t *testing.T) {
	f := newSimpleFx(t)
	text, isErr := f.call(ben, "create_finding", newFinding("reviewers", "anna"))
	refused(t, "reviewers", text, isErr, "not_allowed", "the simple workflow has no reviewers")
	if n := f.findingCount(); n != 1 {
		t.Fatalf("%d findings", n)
	}
	// a token needs no action for them, as for set_field on reviewers there
	text, isErr = f.callTok(ben, mcpToken("create"), "create_finding", newFinding("reviewers", "anna"))
	refused(t, "reviewers with a token", text, isErr, "not_allowed", "the simple workflow has no reviewers")
	f.ok(ben, "create_finding", newFinding("severity", "high", "sections", `{"Impact": "Much."}`))
	if text := f.ok(anna, "read_finding", map[string]any{"engagement": "acme", "finding": "F-002"}); !strings.Contains(text, `"severity":"high"`) || !strings.Contains(text, "Much.") {
		t.Error(text)
	}
}

// The tool names every argument it takes the finding with, and the words of
// the simple workflow offer no reviewers.
func TestCreateFindingTexts(t *testing.T) {
	tl := toolByName["create_finding"]
	for _, name := range []string{"severity", "reason", "cvss", "cvss_reasons", "details", "sections", "assets", "references", "reviewers"} {
		if !slices.ContainsFunc(tl.optional, func(p param) bool { return p.name == name && p.desc != "" }) {
			t.Errorf("no argument %s", name)
		}
	}
	f := newSimpleFx(t)
	i := slices.IndexFunc(CatalogFor(f.s.flow()), func(d ToolDoc) bool { return d.Name == "create_finding" })
	d := CatalogFor(f.s.flow())[i]
	if strings.Contains(d.Desc, "reviewers") {
		t.Errorf("the simple workflow's: %s", d.Desc)
	}
	for _, p := range d.Params {
		if p.Name == "reviewers" && p.Desc != "refused: the simple workflow has none" {
			t.Errorf("its reviewers: %s", p.Desc)
		}
	}
}
