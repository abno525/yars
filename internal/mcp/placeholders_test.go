package mcp

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// create_finding fills the template's placeholders on the server and on a
// clone, and read_finding gives the values as other people's text.
func TestCreateFindingPlaceholders(t *testing.T) {
	f := newFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	saveTpl(t, f, "sqli", "{{title}} at {{url}} on {{host}}.")
	c := cloneOf(t, f)
	args := func(kv ...string) map[string]any {
		m := map[string]any{"engagement": "acme", "title": "SQLi", "template": "sqli"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for name, on := range map[string]*fx{"server": f, "clone": c} {
		made := object(t, name, on.ok(alice, "create_finding", args("host", planted, "url", "https://api/x")))
		text, isErr := on.wire(alice, "read_finding", map[string]any{"engagement": "acme", "finding": made["id"]})
		if isErr || !strings.Contains(text, "SQLi at https://api/x on "+planted+".") {
			t.Fatalf("%s: %s", name, text)
		}
		m := object(t, name, text)
		un, _ := m["untrusted"].(map[string]any)
		if want := map[string]any{"host": planted, "url": "https://api/x", "title": "SQLi"}; !reflect.DeepEqual(un["template_fields"], want) {
			t.Errorf("%s: template_fields %v", name, un["template_fields"])
		}
		if as, _ := un["assets"].([]any); len(as) != 1 || !reflect.DeepEqual(as[0], map[string]any{"host": planted, "url": "https://api/x"}) {
			t.Errorf("%s: assets %v", name, un["assets"])
		}
		if b, _ := json.Marshal(withoutUntrusted(m)); strings.Contains(string(b), planted) || strings.Contains(string(b), "template_fields") {
			t.Errorf("%s: outside untrusted: %s", name, b)
		}
	}
	// one that is left holds the submit, and none are kept without a template
	made := object(t, "create", f.ok(alice, "create_finding", args("url", "https://api/x")))
	if out, isErr := f.call(alice, "transition", map[string]any{"engagement": "acme", "finding": made["id"], "action": "submit"}); !isErr || !strings.Contains(message(t, out), "fill {{host}} in Impact") {
		t.Errorf("submit: %s", out)
	}
	if text := f.ok(alice, "read_finding", f001()); strings.Contains(text, "template_fields") {
		t.Errorf("F-001: %s", text)
	}

	n := f.findingCount()
	for name, x := range map[string]struct {
		args map[string]any
		says string
	}{
		"host without template": {map[string]any{"engagement": "acme", "title": "x", "host": "api"}, "host and url need template"},
		"url without template":  {map[string]any{"engagement": "acme", "title": "x", "url": "https://api/x"}, "host and url need template"},
		"a URL with no scheme":  {args("url", "api/x"), "URL needs a scheme and host"},
		"a heading":             {args("title", "## x"), "invalid section body: Impact: level-2 headings (## ) are reserved for sections; use ### instead"},
	} {
		out, isErr := f.wire(alice, "create_finding", x.args)
		if m := object(t, name, out); !isErr || m["code"] != "invalid" || m["message"] != x.says {
			t.Errorf("%s: %s", name, out)
		}
	}
	if got := f.findingCount(); got != n {
		t.Errorf("%d findings, were %d", got, n)
	}
}

// Every account of the simple workflow fills them too.
func TestSimplePlaceholders(t *testing.T) {
	f := newSimpleFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	saveTpl(t, f, "sqli", "On {{host}}.")
	for name, on := range map[string]*fx{"server": f, "clone": simpleCloneOf(t, f)} {
		m := object(t, name, on.ok(ben, "create_finding", map[string]any{"engagement": "acme", "title": "SQLi " + name, "template": "sqli", "host": "api"}))
		if text := on.ok(anna, "read_finding", map[string]any{"engagement": "acme", "finding": m["id"]}); !strings.Contains(text, "On api.") {
			t.Errorf("%s: %s", name, text)
		}
	}
	m := object(t, "create", f.ok(ben, "create_finding", map[string]any{"engagement": "acme", "title": "SQLi", "template": "sqli"}))
	if out, isErr := f.call(anna, "transition", map[string]any{"engagement": "acme", "finding": m["id"], "action": "complete"}); !isErr || !strings.Contains(message(t, out), "fill {{host}} in Impact") {
		t.Errorf("complete: %s", out)
	}
}

// A template can be pushed with any heading: what holds a finding, and why
// one is not made, names it under untrusted only.
func TestUnfilledNamesNoForeignSection(t *testing.T) {
	f := newFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	if err := f.s.Store.SaveTemplate("sqli", dora.GitAuthor(), func(nf *finding.Finding) (*finding.Finding, error) {
		nf.SetSection(planted, "{{title}} on {{host}}")
		return nf, nf.SetMeta("details", map[string]string{planted: "{{host}}"})
	}); err != nil {
		t.Fatal(err)
	}
	make := map[string]any{"engagement": "acme", "title": "SQLi", "template": "sqli"}
	m := object(t, "create", f.ok(alice, "create_finding", make))
	fd := map[string]any{"engagement": "acme", "finding": m["id"], "action": "submit"}
	out, isErr := f.wire(alice, "transition", fd)
	if !isErr || strings.Contains(out, planted) || !strings.Contains(out, "fill {{host}} in a section") || !strings.Contains(out, "fill {{host}} in a details row") {
		t.Errorf("transition: %s", out)
	}
	delete(fd, "action")
	text, _ := f.wire(alice, "read_finding", fd)
	rest, err := json.Marshal(withoutUntrusted(object(t, "read_finding", text)))
	if err != nil || strings.Contains(string(rest), planted) || !strings.Contains(string(rest), "fill {{host}} in a section") || !strings.Contains(string(rest), "fill {{host}} in a details row") {
		t.Errorf("read_finding: %s", rest)
	}
	make["title"] = "## x"
	out, isErr = f.wire(alice, "create_finding", make)
	m = object(t, "create_finding", out)
	un, _ := m["untrusted"].(map[string]any)
	if !isErr || m["code"] != "invalid" || m["message"] != "invalid section body: level-2 headings (## ) are reserved for sections; use ### instead" || un["detail"] != planted {
		t.Errorf("create_finding: %s", out)
	}
	if got := f.findingCount(); got != 2 {
		t.Errorf("%d findings", got)
	}
}

// The descriptions name the placeholders and what is done with them.
func TestPlaceholderTexts(t *testing.T) {
	d := toolByName["create_finding"].desc
	for _, name := range finding.Placeholders {
		if !strings.Contains(d, "{{"+name+"}}") {
			t.Errorf("create_finding does not name %s: %s", name, d)
		}
	}
	if d := toolByName["read_finding"].desc; !strings.Contains(d, store.TemplateFieldsKey+" (") {
		t.Errorf("read_finding does not tell of %s", store.TemplateFieldsKey)
	}
}
