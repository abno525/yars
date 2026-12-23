package export

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

func scopedInput(t *testing.T) Input {
	in := reportInput(t)
	in.Scope = store.Scope{
		Targets:    []store.ScopeTarget{{Target: "https://app.example/?a=1&b=<2>", Note: `the "shop"`}, {Target: "10.0.0.0/8"}},
		OutOfScope: []store.ScopeTarget{{Target: "mail.example", Note: "a third party's"}},
	}
	return in
}

const (
	targetsTable = `<table class="rp-targets"><thead><tr><th>Target</th><th>Note</th></tr></thead><tbody>` + "\n" +
		"<tr><td>https://app.example/?a=1&amp;b=&lt;2&gt;</td><td>the &#34;shop&#34;</td></tr>\n<tr><td>10.0.0.0/8</td><td></td></tr>\n</tbody></table>\n"
	outTable = `<table class="rp-targets"><thead><tr><th>Target</th><th>Note</th></tr></thead><tbody>` + "\n" +
		"<tr><td>mail.example</td><td>a third party&#39;s</td></tr>\n</tbody></table>\n"
)

// The scope lists follow the report sections of the second chapter. An empty
// list prints nothing.
func TestReportTargets(t *testing.T) {
	in := scopedInput(t)
	for name, f := range map[string]func(Input) string{"report": Report, "preview": Preview} {
		inOrder(t, f(in), `id="rp-scope"`, "<h2>Scope</h2>", "<h2>Targets</h2>\n"+targetsTable+"<h2>Out of scope</h2>\n"+outTable+`<table class="rp-kv">`)
		one := in
		one.Scope.Targets = nil
		if x := f(one); strings.Contains(x, "<h2>Targets</h2>") || strings.Count(x, "rp-targets") != 1 || !strings.Contains(x, "<h2>Out of scope</h2>\n"+outTable) {
			t.Errorf("the %s without targets:\n%s", name, x)
		}
		one.Scope = store.Scope{}
		if x := f(one); strings.Contains(x, "rp-targets") || strings.Contains(x, "Out of scope") {
			t.Errorf("the %s without a scope:\n%s", name, x)
		}
	}
}

// The documents of plain text have them before the findings, in XML that
// Confluence takes.
func TestTargetsInDocuments(t *testing.T) {
	in := scopedInput(t)
	x := XHTML(in, true)
	inOrder(t, x, "<h1>Scope</h1>", "<h1>Targets</h1>\n"+targetsTable+"<h1>Out of scope</h1>\n"+outTable+"<h1>1 ")
	dec := xml.NewDecoder(strings.NewReader("<div>" + targetsTable + outTable + "</div>"))
	for {
		if _, err := dec.Token(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	z, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	if x := unzip(t, z.Data)["acme/index.html"]; !strings.Contains(x, targetsTable) || !strings.Contains(x, outTable) {
		t.Errorf("the HTML ZIP:\n%s", x)
	}
	var full bytes.Buffer
	if _, err := FullZip(&full, in, t.TempDir(), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if x := unzip(t, full.Bytes())["acme/report.html"]; !strings.Contains(x, targetsTable) || !strings.Contains(x, outTable) {
		t.Errorf("the Full ZIP:\n%s", x)
	}
}

// A page pushed to Confluence has them, unless it is one finding's own.
func TestTargetsConfluencePush(t *testing.T) {
	in := scopedInput(t)
	one := in
	one.Findings = in.Findings[:1]
	for _, c := range []struct {
		in   Input
		want bool
	}{{in, true}, {one, false}} {
		c1 := &fakeConfluence{pages: map[string]*fakePage{}}
		r, e := confSetup(t, c1)
		if _, err := r.Run(context.Background(), e, c.in); err != nil {
			t.Fatal(err)
		}
		all := strings.Join(c1.writes, "\n")
		for _, word := range []string{"Out of scope", "mail.example", "10.0.0.0/8"} {
			if len(c1.writes) == 0 || strings.Contains(all, word) != c.want {
				t.Errorf("a page of %d findings, %s:\n%s", len(c.in.Findings), word, all)
			}
		}
	}
}

func TestTargetsScript(t *testing.T) {
	r, dir := runner(t, "")
	writeFile(t, dir, "dump.sh", "#!/bin/sh\ncat\n", 0o755)
	for want, in := range map[string]Input{
		`{"targets":[{"target":"https://app.example/?a=1&b=<2>","note":"the \"shop\""},{"target":"10.0.0.0/8","note":""}],"out_of_scope":[{"target":"mail.example","note":"a third party's"}]}`: scopedInput(t),
		`{"targets":[],"out_of_scope":[]}`: input(t),
	} {
		res, err := r.Run(context.Background(), Exporter{ID: "s", Type: "script", Script: "dump.sh", Extension: "json"}, in)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct{ Scope json.RawMessage }
		if err := json.Unmarshal(res.Data, &doc); err != nil {
			t.Fatal(err)
		}
		if got := strings.NewReplacer(`\u0026`, "&", `\u003c`, "<", `\u003e`, ">").Replace(string(doc.Scope)); got != want {
			t.Errorf("the script reads %s\nwant %s", got, want)
		}
	}
}

// The heads are in the report's language in every document.
func TestTargetsLanguage(t *testing.T) {
	in := scopedInput(t)
	in.Brand.Words = Words{"scope.targets": "Ziele", "scope.out": "Außerhalb & mehr", "scope.target": "Ziel", "scope.note": "Notiz"}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false)} {
		for _, want := range []string{">Ziele</h", ">Außerhalb &amp; mehr</h", "<th>Ziel</th><th>Notiz</th>"} {
			if !strings.Contains(x, want) {
				t.Errorf("the %s lacks %s", name, want)
			}
		}
	}
}

// Long targets and notes wrap in their columns, and a long list goes on over
// the pages.
func TestPDFTargetsStayOnThePage(t *testing.T) {
	in := input(t)
	in.Scope.Targets = []store.ScopeTarget{{Target: "https://app.example/" + strings.Repeat("a1b2c3d4", 35), Note: longText}, {Target: longURL, Note: longURL}, {Target: longText}}
	for range 60 {
		in.Scope.OutOfScope = append(in.Scope.OutOfScope, store.ScopeTarget{Target: "srv.example", Note: "a third party's"})
	}
	if got := tooWide(t, t.TempDir(), Report(in)); len(got) != 0 {
		t.Errorf("runs off the page:\n%s", strings.Join(got, "\n"))
	}
}

func TestWordTargetsReal(t *testing.T) {
	doc := wordParts(t, scopedInput(t))["word/document.xml"]
	if got := strings.Join(styled(doc, "Heading3"), "|"); !strings.HasPrefix(got, "Scope|Targets|Out of scope|") {
		t.Errorf("the headings: %q", got)
	}
	if !strings.Contains(doc, "10.0.0.0/8") || !strings.Contains(doc, "mail.example") {
		t.Errorf("Word lacks a target:\n%s", doc)
	}
}
