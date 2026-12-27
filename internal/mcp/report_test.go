package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// reportSection is a section of read_report as it is sent.
type reportSection struct {
	Name, Base string
	Untrusted  struct{ Body string }
}

// report is read_report's sections by name, and their names in order.
func (f *fx) report(eng string) (map[string]reportSection, []string) {
	f.t.Helper()
	text, isErr := f.wire(dora, "read_report", map[string]any{"engagement": eng})
	var out struct{ Sections []reportSection }
	if err := json.Unmarshal([]byte(text), &out); isErr || err != nil {
		f.t.Fatalf("read_report: %v %s", err, text)
	}
	by, names := map[string]reportSection{}, []string(nil)
	for _, s := range out.Sections {
		by[s.Name] = s
		names = append(names, s.Name)
	}
	return by, names
}

// scope is the arguments of an update of the section Scope, plus the given
// ones.
func scope(kv ...string) map[string]any {
	m := map[string]any{"engagement": "acme", "section": "Scope", "body": "The shop."}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// read_report gives every configured section, a section never written too,
// in the configuration's order, with its text under untrusted only.
func TestReadReport(t *testing.T) {
	f := newFx(t)
	if err := f.s.Store.UpdateReportSection("acme", "Scope", planted, "", alice.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	secs, names := f.report("acme")
	if !slices.Equal(names, f.s.conf().ReportSections) {
		t.Fatalf("sections %q", names)
	}
	if s := secs["Scope"]; s.Untrusted.Body != planted+"\n" || s.Base != store.BodyHash(planted+"\n") {
		t.Errorf("Scope: %+v", s)
	}
	if s := secs["Methodology"]; s.Untrusted.Body != "" || s.Base != store.BodyHash("") {
		t.Errorf("a section never written: %+v", s)
	}
	text, _ := f.wire(bob, "read_report", map[string]any{"engagement": "acme"})
	if b, _ := json.Marshal(withoutUntrusted(object(t, "read_report", text))); strings.Contains(string(b), planted) {
		t.Errorf("the text is outside untrusted: %s", b)
	}
	text, isErr := f.call(dora, "read_report", map[string]any{"engagement": "nope"})
	refused(t, "no such engagement", text, isErr, "not_found", "not found")
}

// read_report gives the scope lists too, under untrusted only. A file that does
// not load is said so, without a word of it, and the sections still come.
func TestReadReportScope(t *testing.T) {
	f := newFx(t)
	read := func() (string, map[string]any) {
		t.Helper()
		text, isErr := f.wire(bob, "read_report", map[string]any{"engagement": "acme"})
		m := object(t, "read_report", text)
		if isErr || len(m["sections"].([]any)) != len(f.s.conf().ReportSections) {
			t.Fatalf("read_report: %s", text)
		}
		return text, m["scope"].(map[string]any)
	}
	none := store.TargetsHash(nil)
	if text, _ := read(); !strings.Contains(text, `"scope":{"targets_base":"`+none+`","out_of_scope_base":"`+none+`","untrusted":{"targets":[],"out_of_scope":[]}}`) {
		t.Errorf("without a scope: %s", text)
	}
	for list, row := range map[string]store.ScopeTarget{store.TargetsIn: {Target: "app.example", Note: planted}, store.TargetsOut: {Target: planted}} {
		if err := f.s.Store.UpdateTargets("acme", list, []store.ScopeTarget{row}, "", alice); err != nil {
			t.Fatal(err)
		}
	}
	text, sc := read()
	theirs := sc["untrusted"].(map[string]any)
	in, out := theirs["targets"].([]any), theirs["out_of_scope"].([]any)
	if len(in) != 1 || in[0].(map[string]any)["target"] != "app.example" || in[0].(map[string]any)["note"] != planted || len(out) != 1 || out[0].(map[string]any)["target"] != planted {
		t.Errorf("the lists: %s", text)
	}
	if b, _ := json.Marshal(withoutUntrusted(object(t, "read_report", text))); strings.Contains(string(b), planted) {
		t.Errorf("a target is outside untrusted: %s", b)
	}

	file := filepath.Join(f.s.Store.Repo().Dir, "engagements", "acme", "report", "scope.yaml")
	if err := os.WriteFile(file, []byte("targets: marker7q\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if text, sc := read(); sc["problem"] != "report/scope.yaml does not load; change it on the server" || sc["targets_base"] != nil || sc["out_of_scope_base"] != nil || strings.Contains(text, "marker7q") {
		t.Errorf("a broken file: %s", text)
	}
	text, isErr := f.call(bob, "update_scope", setScope("targets", `[{"target":"app.example"}]`))
	refused(t, "a change of a broken file", text, isErr, "invalid", "report/scope.yaml does not load; change it on the server")
}

// update_report_section writes a section as the Report tab does: anyone on
// the team, by a commit of their own. The answer's base is that of the text
// as it is stored, so the next edit takes it.
func TestUpdateReportSection(t *testing.T) {
	f := newFx(t)
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	was, _ := f.report("acme")
	first := was["Scope"].Base
	m := object(t, "update", f.ok(bob, "update_report_section", scope("body", "\r\nThe shop.\r\nThe API.\r\n\r\n", "base", first)))
	if got := f.lastCommit(); got != "bob|report: edit Scope" {
		t.Fatalf("commit %q", got)
	}
	now, _ := f.report("acme")
	if s := now["Scope"]; s.Untrusted.Body != "The shop.\nThe API.\n" || m["base"] != s.Base || !strings.HasPrefix(m["message"].(string), "updated Scope") {
		t.Fatalf("answered %v, stored %+v", m, s)
	}
	second := m["base"].(string)
	f.ok(alice, "update_report_section", scope("body", "The shop only.", "base", second))
	f.ok(alice, "update_report_section", scope("body", "Without a base."))

	head := f.lastCommit()
	text, isErr := f.call(bob, "update_report_section", scope("base", second))
	refused(t, "a stale base", text, isErr, "conflict", "the section changed since you read it; read_report again and retry")
	text, isErr = f.call(bob, "update_report_section", scope("section", "Impact"))
	refused(t, "a finding's section", text, isErr, "invalid", `unknown report section "Impact"; valid sections: `+strings.Join(f.s.conf().ReportSections, ", "))
	text, isErr = f.call(bob, "update_report_section", scope("section", " "))
	refused(t, "a blank section", text, isErr, "invalid", `missing argument "section"`)
	text, isErr = f.call(bob, "update_report_section", scope("body", "## Heading"))
	refused(t, "a heading of the report", text, isErr, "invalid", "invalid section body")
	text, isErr = f.call(pen2, "update_report_section", scope("engagement", "beta"))
	refused(t, "another team's engagement", text, isErr, "not_found", "not found")
	text, isErr = f.call(pen2, "read_report", map[string]any{"engagement": "beta"})
	refused(t, "another team's report", text, isErr, "not_found", "not found")
	if got := f.lastCommit(); got != head {
		t.Errorf("a refused call made the commit %q", got)
	}

	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	text, isErr = f.call(bob, "update_report_section", scope())
	refused(t, "archived", text, isErr, "archived", "archived")
	if s, _ := f.report("acme"); s["Scope"].Untrusted.Body != "Without a base.\n" {
		t.Errorf("the archived report: %+v", s["Scope"])
	}
}

// The text a section has already, or none for one that nobody wrote, makes no
// commit, and the answer's base is that of the text as it stands.
func TestUpdateReportSectionUnchanged(t *testing.T) {
	f := newFx(t)
	f.ok(bob, "update_report_section", scope())
	head := f.lastCommit()
	for section, body := range map[string]string{"Scope": "\nThe shop.\n\n", "Methodology": ""} {
		m := object(t, "update", f.ok(alice, "update_report_section", scope("section", section, "body", body)))
		if got := f.lastCommit(); got != head {
			t.Errorf("%s made the commit %q", section, got)
		}
		if secs, _ := f.report("acme"); m["base"] != secs[section].Base {
			t.Errorf("%s: base %v, read_report gives %s", section, m["base"], secs[section].Base)
		}
		f.ok(bob, "update_report_section", scope("section", section, "body", body+"More.", "base", m["base"].(string)))
		head = f.lastCommit()
	}
}

// A token needs edit; its write is marked with its number.
func TestUpdateReportSectionToken(t *testing.T) {
	f := newFx(t)
	tok := func(scopes ...string) db.TokenInfo { return db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: scopes} }
	text, isErr := f.callTok(bob, tok("read", "comment"), "update_report_section", scope())
	refused(t, "a token without edit", text, isErr, "not_allowed", "this token may not edit findings")
	if text, isErr := f.callTok(bob, tok("edit"), "update_report_section", scope()); isErr {
		t.Fatal(text)
	}
	if got := f.trailer(); got != "token #7" {
		t.Errorf("trailer %q", got)
	}
	if got := f.auditRows()[0]; got != "bob mcp.update_report_section acme token #7" {
		t.Errorf("audit row %q", got)
	}
}

// Both work in the simple workflow.
func TestReportSimple(t *testing.T) {
	f := newSimpleFx(t)
	f.ok(ben, "update_report_section", scope())
	if got := f.lastCommit(); got != "ben|report: edit Scope" {
		t.Errorf("commit %q", got)
	}
	if s, _ := f.report("acme"); s["Scope"].Untrusted.Body != "The shop.\n" {
		t.Errorf("%+v", s["Scope"])
	}
}
