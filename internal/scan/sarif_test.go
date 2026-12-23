package scan

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// The rules stand behind the results, as some tools write them.
func TestSARIF(t *testing.T) {
	res := mustRead(t, fixture(t, "one-run.sarif"))
	want := Result{Tool: "sarif:ExampleLint", Assets: 3, Issues: []Issue{
		{Key: "sql-injection", Title: "SQL query built from user input", Severity: "high", Score: "8.8",
			Description: "A query is built from a value of the request.", Solution: "Use a query with parameters.",
			Refs:     "- https://docs.example.test/rules/sql-injection\n- CWE-89\n- A03:2021",
			Evidence: "src/shop/item.go, line 42\n\nThe value id reaches the query.",
			Assets:   []finding.Asset{{Host: "src/shop/item.go", Note: "line 42; line 77"}, {Host: "src/shop/list.go", Note: "line 5"}}},
		{Key: "todo", Title: "Todo", Severity: "low", Description: "TODO in the code.",
			Assets: []finding.Asset{{Host: "shop.main"}}},
	}}
	if !reflect.DeepEqual(res, want) {
		t.Errorf("got  %+v\nwant %+v", res, want)
	}
}

// sarifFileOf is a file with one run of the tool T.
func sarifFileOf(rules string, results ...string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[` + rules + `]}},"results":[` + strings.Join(results, ",") + `]}]}`
}

func oneSARIF(t *testing.T, rules string, results ...string) Issue {
	t.Helper()
	res := mustRead(t, sarifFileOf(rules, results...))
	if len(res.Issues) != 1 {
		t.Fatalf("%d issues", len(res.Issues))
	}
	return res.Issues[0]
}

func TestSARIFSeverity(t *testing.T) {
	for name, c := range map[string]struct{ rule, result, want string }{
		"score 9":                    {`"properties":{"security-severity":"9.0"}`, `"level":"note"`, "critical 9.0"},
		"score 8.9":                  {`"properties":{"security-severity":8.9}`, `"level":"note"`, "high 8.9"},
		"score 4":                    {`"properties":{"security-severity":"4.0"}`, ``, "medium 4.0"},
		"score 0.1":                  {`"properties":{"security-severity":"0.1"}`, ``, "low 0.1"},
		"score 0":                    {`"properties":{"security-severity":"0.0"}`, ``, "info 0.0"},
		"no score":                   {`"properties":{"security-severity":"11"}`, `"level":"error"`, "high "},
		"error":                      {``, `"level":"error"`, "high "},
		"warning":                    {``, `"level":"warning"`, "medium "},
		"note":                       {``, `"level":"note"`, "low "},
		"none":                       {``, `"level":"none"`, "info "},
		"no level":                   {``, ``, "medium "},
		"the rule's level":           {`"defaultConfiguration":{"level":"error"}`, ``, "high "},
		"the result's own level":     {`"defaultConfiguration":{"level":"error"}`, `"level":"note"`, "low "},
		"a kind without a level":     {`"defaultConfiguration":{"level":"error"}`, `"kind":"open"`, "info "},
		"another tool's own wording": {`"properties":{"severity":"critical"}`, `"level":"note"`, "low "},
	} {
		more := func(s string) string { return strings.TrimSuffix(","+s, ",") }
		is := oneSARIF(t, `{"id":"r"`+more(c.rule)+`}`, `{"ruleId":"r"`+more(c.result)+`}`)
		if got := is.Severity + " " + is.Score; got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// the highest of a rule's results
	if is := oneSARIF(t, `{"id":"r"}`, `{"ruleId":"r","level":"note"}`, `{"ruleId":"r","level":"error"}`, `{"ruleId":"r"}`); is.Severity != "high" {
		t.Errorf("of three: %s", is.Severity)
	}
}

func TestSARIFResults(t *testing.T) {
	at := func(uri string) string {
		return `{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"}}}]}`
	}
	for uri, want := range map[string]finding.Asset{
		"src/a.go":               {Host: "src/a.go"},
		"https://a.test/x?y=1":   {URL: "https://a.test/x?y=1"},
		"file:///home/a.go":      {Host: "file:///home/a.go"},
		"a.go:12":                {Host: "a.go:12"},
		`a\nb\u202e.go`:          {Host: "a b.go"},
		`javascript:alert(1)`:    {Host: "javascript:alert(1)"},
		"https://a.test/\\u202e": {URL: "https://a.test/"},
	} {
		if is := oneSARIF(t, "", at(uri)); len(is.Assets) != 1 || is.Assets[0] != want {
			t.Errorf("%s: %+v, want %+v", uri, is.Assets, want)
		}
	}
	// a result without a place is an issue without an asset, and a place no
	// finding takes is left out
	for _, r := range []string{`{"ruleId":"r"}`, at(strings.Repeat("a", maxHost+1)), at("")} {
		if is := oneSARIF(t, "", r); len(is.Assets) != 0 || is.Title != "r" {
			t.Errorf("%.40s: %+v", r, is)
		}
	}
	// what is no issue
	for _, r := range []string{`"kind":"pass"`, `"kind":"notApplicable"`, `"baselineState":"absent"`} {
		if got := refused(t, sarifFileOf("", `{"ruleId":"r",`+r+`}`), defaultLimits); got != "no issues in the file" {
			t.Errorf("%s: %q", r, got)
		}
	}
	// how a result names its rule
	const rules = `{"id":"a","shortDescription":{"text":"A"}},{"id":"b","shortDescription":{"text":"B"}}`
	for r, want := range map[string]string{
		`"ruleId":"b"`:               "b B",
		`"ruleIndex":1`:              "b B",
		`"ruleId":"b","ruleIndex":0`: "b B",
		`"rule":{"id":"b"}`:          "b B",
		`"rule":{"index":1}`:         "b B",
		`"ruleId":"b/sub"`:           "b/sub B",
		`"ruleId":"c"`:               "c c",
		`"ruleIndex":7,"message":{"text":"Some  Text"}`:  "some text Some Text",
		`"ruleIndex":-1,"message":{"text":"Some  Text"}`: "some text Some Text",
	} {
		if is := oneSARIF(t, rules, "{"+r+"}"); is.Key+" "+is.Title != want {
			t.Errorf("%s: %q %q, want %q", r, is.Key, is.Title, want)
		}
	}
	// by its number and by its name it is one issue
	if is := oneSARIF(t, rules, `{"ruleIndex":1,"locations":[{"logicalLocations":[{"name":"x"}]}]}`, `{"ruleId":"b","locations":[{"logicalLocations":[{"name":"y"}]}]}`); len(is.Assets) != 2 {
		t.Errorf("%+v", is)
	}
	// the rules of an extension, and those of another run
	file := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"},"extensions":[{"rules":[{"id":"x","shortDescription":{"text":"X"}}]}]},"results":[{"ruleId":"x"}]},` +
		`{"tool":{"driver":{"name":"T"}},"results":[{"ruleId":"x","locations":[{"logicalLocations":[{"name":"y"}]}]},{"ruleId":"z"}]},{"tool":{"driver":{"name":"Other"}},"results":[]}]}`
	if res := mustRead(t, file); res.Tool != "sarif:T" || len(res.Issues) != 2 || res.Issues[0].Title != "X" || len(res.Issues[0].Assets) != 1 {
		t.Errorf("%+v", res)
	}
}

func TestSARIFRefused(t *testing.T) {
	good := sarifFileOf("", `{"ruleId":"r"}`)
	for name, c := range map[string]struct{ file, want string }{
		"no run":         {`{"version":"2.1.0","runs":[]}`, "no issues in the file"},
		"no result":      {sarifFileOf(""), "no issues in the file"},
		"another file":   {`{"version":"7","site":[{}]}`, "not a Nessus, Burp, Nuclei, SARIF or CSV file"},
		"an old version": {strings.Replace(good, "2.1.0", "1.0.0", 1), "not SARIF 2.1.0"},
		"two tools": {`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"A"}},"results":[{"ruleId":"r"}]},{"tool":{"driver":{"name":"B"}},"results":[{"ruleId":"r"}]}]}`,
			"the file has results of more than one tool"},
		"a second document": {good + "\n" + good, "the file is broken at line 2"},
		"cut off":           {good[:len(good)-3], "the file is broken at line 1"},
	} {
		if got := refused(t, c.file, defaultLimits); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if res := mustRead(t, `{"runs":[{"results":[{"ruleId":"r"}]}]}`); res.Tool != "sarif" || len(res.Issues) != 1 {
		t.Errorf("without a version and a tool's name: %+v", res)
	}
}

func TestSARIFLimits(t *testing.T) {
	at := func(rule, host string) string {
		return `{"ruleId":"` + rule + `","locations":[{"logicalLocations":[{"name":"` + host + `"}]}]}`
	}
	two := sarifFileOf("", at("a", "h1"), at("b", "h2"))
	for name, c := range map[string]struct {
		file string
		set  func(*limits, int)
		at   int
		want string
	}{
		"issues":             {two, func(l *limits, n int) { l.issues = n }, 2, "more than 1 issues"},
		"assets":             {two, func(l *limits, n int) { l.assets = n }, 2, "more than 1 assets"},
		"rules":              {sarifFileOf(`{"id":"x"},{"id":"y"}`, at("a", "h")), func(l *limits, n int) { l.assets = n }, 2, "more than 1 rules"},
		"assets of a result": {sarifFileOf("", strings.Replace(at("a", "h1"), `[{"logical`, `[{"logicalLocations":[{"name":"h2"}]},{"logical`, 1)), func(l *limits, n int) { l.assets = n }, 2, "more than 1 assets"},
		"text":               {two, func(l *limits, n int) { l.kept = int64(n) }, 2 * len("aah1"), "more than 7 B of text"},
		"depth":              {two, func(l *limits, n int) { l.depth = n }, 9, "more than 8 levels deep"},
	} {
		lim := defaultLimits
		c.set(&lim, c.at)
		if _, err := read(context.Background(), strings.NewReader(c.file), lim); err != nil {
			t.Errorf("%s at its limit: %v", name, err)
		}
		c.set(&lim, c.at-1)
		if got := refused(t, c.file, lim); got != c.want {
			t.Errorf("%s over its limit: %q, want %q", name, got, c.want)
		}
	}
	// the texts of rules nobody broke stay in memory too, until their run ends
	lim := defaultLimits
	lim.kept = 1 << 10
	long := strings.Repeat("x", 600)
	for name, rules := range map[string]string{
		"a rule's text":     `{"id":"x","help":{"text":"` + long + long + `"}}`,
		"one ID many times": `{"id":"` + long + `"},{"id":"` + long + `"}`,
		"tags":              `{"id":"x","properties":{"tags":["https://a.test/` + long + `","https://b.test/` + long + `"]}}`,
	} {
		if got := refused(t, sarifFileOf(rules, at("a", "h")), lim); got != "more than 1 KB of text" {
			t.Errorf("%s: %q", name, got)
		}
	}
	// the same place a thousand times is one asset
	var many []string
	for i := range 1000 {
		many = append(many, fmt.Sprintf(`{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":%d}}}]}`, i+1))
	}
	if is := oneSARIF(t, "", many...); len(is.Assets) != 1 || len(is.Assets[0].Note) > maxHost || !strings.HasPrefix(is.Assets[0].Note, "line 1; line 2; ") {
		t.Errorf("%d assets, %.60s", len(is.Assets), is.Assets[0].Note)
	}
}

func TestSARIFTextsAreSectionBodies(t *testing.T) {
	const bad = `## x\n~~~\n` + "```" + `\n[a](http://h)\u0000\u202e`
	for _, tool := range []string{"T", "YARS"} {
		file := strings.Replace(sarifFileOf(`{"id":"r","helpUri":"javascript:x","shortDescription":{"text":"`+bad+`"},"fullDescription":{"text":"`+bad+`"},"help":{"text":"## Description\n\n`+bad+`"},"properties":{"tags":["`+bad+`"]}}`,
			`{"ruleId":"r","message":{"text":"`+bad+`!"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"`+bad+`"}}}]}`), `"T"`, `"`+tool+`"`, 1)
		is := mustRead(t, file).Issues[0]
		for _, s := range []string{is.Description, is.Solution, is.Evidence, is.Refs} {
			if err := finding.ValidateBody(s); err != nil {
				t.Errorf("%q: %v", s, err)
			}
		}
		if s := fmt.Sprint(is); strings.ContainsAny(s, "\u202e\x00") || strings.Contains(is.Title+is.Assets[0].Host, "\n") {
			t.Errorf("%q", s)
		}
	}
}
