package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNuclei(t *testing.T) {
	res := mustRead(t, fixture(t, "five-events.jsonl"))
	want := Result{Tool: "nuclei", Assets: 4, Issues: []Issue{
		{Key: "CVE-2099-0001", Title: "Example Shop - SQL Injection", Severity: "critical", Score: "9.8",
			Description: "Example Shop before 2.1 is vulnerable to SQL injection.", Solution: "Update to 2.1.",
			Refs: "- https://docs.example.test/advisory/1\n- CVE-2099-0001\n- CWE-89",
			Evidence: "https://shop.example.test/item?id=1%27\n\n```\n8.0.1-example\nroot@localhost\n```\n\n" +
				"```\nGET /item?id=1%27 HTTP/1.1\nHost: shop.example.test\nCookie: sid=[REDACTED]\n```\n\n" +
				"```\nHTTP/1.1 500 Internal Server Error\nSet-Cookie: sid=[REDACTED]; Path=/\n\nsyntax error\n```",
			Assets: []finding.Asset{{URL: "https://shop.example.test/item?id=1%27", Note: "192.0.2.10"}}},
		{Key: "missing-headers:x-frame-options", Title: "Missing Security Headers (x-frame-options)", Severity: "info",
			Assets: []finding.Asset{{URL: "https://shop.example.test", Note: "192.0.2.10"}}},
		{Key: "missing-headers:referrer-policy", Title: "Missing Security Headers (referrer-policy)", Severity: "info",
			Assets: []finding.Asset{{URL: "https://shop.example.test", Note: "192.0.2.10"}}},
		{Key: "old-ssh", Title: "Old SSH Server", Severity: "info", // the last line did not match
			Assets: []finding.Asset{{Host: "mail.example.test", Port: "22", Note: "192.0.2.11"}}},
	}}
	if !reflect.DeepEqual(res, want) {
		t.Errorf("got  %+v\nwant %+v", res, want)
	}
}

// event is a line of a Nuclei file with more members.
func event(id, at string, more ...string) string {
	return `{"template-id":"` + id + `","matched-at":"` + at + `"` + strings.Join(append([]string{""}, more...), ",") + "}\n"
}

func TestNucleiItems(t *testing.T) {
	one := func(lines ...string) Issue {
		t.Helper()
		res := mustRead(t, strings.Join(lines, ""))
		if len(res.Issues) != 1 {
			t.Fatalf("%d issues", len(res.Issues))
		}
		return res.Issues[0]
	}
	for sev, want := range map[string]string{"Critical": "critical", "high": "high", " medium": "medium", "low": "low", "info": "info", "unknown": "info", "": "info"} {
		if is := one(event("a", "h", `"info":{"severity":"`+sev+`"}`)); is.Severity != want || is.Title != "a" {
			t.Errorf("severity %q: %+v", sev, is)
		}
	}
	if is := one(event("a", "h", `"info":{"severity":"low"}`), event("a", "h", `"info":{"severity":"high","description":"D"}`)); is.Severity != "high" || is.Description != "D" || len(is.Assets) != 1 {
		t.Errorf("two of one issue: %+v", is)
	}
	// where: an address with a scheme, else host and port, else the host's own
	for in, want := range map[string]finding.Asset{
		`"matched-at":"https://a.test/x"`:                       {URL: "https://a.test/x"},
		`"matched-at":"ldap://a.test:389"`:                      {URL: "ldap://a.test:389"},
		`"matched-at":"a.test:22"`:                              {Host: "a.test", Port: "22"},
		`"matched-at":"[2001:db8::1]:22"`:                       {Host: "2001:db8::1", Port: "22"},
		`"matched-at":"a.test","port":"53","ip":"192.0.2.1"`:    {Host: "a.test", Port: "53", Note: "192.0.2.1"},
		`"matched-at":"a.test","port":53`:                       {Host: "a.test", Port: "53"},
		`"matched-at":"192.0.2.1:22","ip":"192.0.2.1"`:          {Host: "192.0.2.1", Port: "22"},
		`"host":"a.test:22"`:                                    {Host: "a.test", Port: "22"},
		`"matched-at":"a.test:99999"`:                           {Host: "a.test:99999"},
		`"matched-at":"a\nb\u202e.test"`:                        {Host: "a b.test"},
		`"matched-at":"` + strings.Repeat("a", maxHost) + `"`:   {Host: strings.Repeat("a", maxHost)},
		`"url":"https://a.test/","matched-at":"javascript:x()"`: {Host: "javascript:x()"},
	} {
		if is := one(`{"template-id":"a",` + in + "}"); len(is.Assets) != 1 || is.Assets[0] != want {
			t.Errorf("%.80s: %+v, want %+v", in, is.Assets, want)
		}
	}
	// one that no finding takes is left out, not its issue
	for _, in := range []string{`"matched-at":"` + strings.Repeat("a", maxHost+1) + `"`, `"matched-at":""`} {
		if is := one(`{"template-id":"a",` + in + "}"); len(is.Assets) != 0 {
			t.Errorf("%.40s: %d assets", in, len(is.Assets))
		}
	}
	// lists and single texts, and nothing where no text belongs
	is := one(event("a", "h", `"info":{"name":["N","M"],"reference":"https://a.test/_x_ javascript:x","classification":{"cve-id":"CVE-2020-1234, CVE-1](x)","cwe-id":["cwe-079","CWE-79"],"cvss-score":"7.5"},"description":{"x":"no"}}`,
		`"extracted-results":[1,true,null,["x"]],"request":null`))
	if is.Title != "N" || is.Refs != "- https://a.test/_x\\_\n- CVE-2020-1234\n- CWE-79" || is.Score != "7.5" || is.Description != "" || is.Evidence != "h\n\n```\n1\ntrue\nx\n```" {
		t.Errorf("%+v", is)
	}
	// a line without an ID is passed over once the file is known
	if res := mustRead(t, event("a", "h")+"{}\n{\"info\":{\"name\":\"x\"}}\n\n"+event("b", "h")); len(res.Issues) != 2 {
		t.Errorf("%d issues", len(res.Issues))
	}
	// a long ID stays an ID of its own
	long := strings.Repeat("x", 150)
	res := mustRead(t, event(long+"1", "h")+event(long+"2", "h")+event(long+"1", "g"))
	if len(res.Issues) != 2 || len(res.Issues[0].Assets) != 2 || len([]rune(res.Issues[0].Key)) > maxKey {
		t.Errorf("long IDs: %+v", res)
	}
}

// What a JSON file is refused for, with the line it is broken at.
func TestJSONRefused(t *testing.T) {
	const none = "not a Nessus, Burp, Nmap, Nuclei, SARIF or CSV file"
	good := event("a", "h")
	for name, c := range map[string]struct{ file, want string }{
		"an empty object":       {"{}", none},
		"another object":        {`{"a":{"template-id":"x"}}`, none},
		"a list":                {"[" + strings.TrimSpace(good) + "]", none},
		"cut off":               {good + good[:20], "the file is broken at line 2"},
		"cut off with a break":  {good + "\n\n" + good[:20] + "\n", "the file is broken at line 4"},
		"broken in the third":   {good + good + `{"template-id":x}` + "\n" + good, "the file is broken at line 3"},
		"blank lines before":    {"\n\n" + `{"template-id" "x"}`, "the file is broken at line 3"},
		"no object":             {good + "1\n", "the file is broken at line 2"},
		"a list later":          {good + "[]\n", "the file is broken at line 2"},
		"a line in a text":      {"{\"template-id\":\"a\nb\"}", "the file is broken at line 1"},
		"nothing matched":       {event("a", "h", `"matcher-status":false`), "no issues in the file"},
		"UTF-16 without a mark": {"{\x00\"\x00", "the file is not UTF-8"},
	} {
		if got := refused(t, c.file, defaultLimits); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	for _, n := range []int{1, 20, len(good) + 5} {
		if _, err := Read(context.Background(), io.MultiReader(strings.NewReader((good + good)[:n]), brokenReader{})); err != io.ErrUnexpectedEOF {
			t.Errorf("after %d bytes: %v", n, err)
		}
	}
}

func TestJSONLimits(t *testing.T) {
	two := event("a", "h1") + event("b", "h2")
	for name, c := range map[string]struct {
		file string
		set  func(*limits, int)
		at   int
		want string
	}{
		"depth":  {event("a", "h", `"x":[[{}]]`), func(l *limits, n int) { l.depth = n }, 4, "more than 3 levels deep"},
		"issues": {two, func(l *limits, n int) { l.issues = n }, 2, "more than 1 issues"},
		"assets": {two, func(l *limits, n int) { l.assets = n }, 2, "more than 1 assets"},
		"file":   {two, func(l *limits, n int) { l.file = int64(n) }, len(two), "the file is larger than 1 GB"},
		"text":   {two, func(l *limits, n int) { l.kept = int64(n) }, 2 * len("a"+"a"+"h1"), "more than 7 B of text"},
		"value":  {event("a", "h", `"x":"`+strings.Repeat("x", 1024)+`"`), func(l *limits, n int) { l.token = int64(n) }, 1024, "one value is larger than 1023 B"},
		"key":    {event("a", "h", `"`+strings.Repeat("x", 1024)+`":1`), func(l *limits, n int) { l.token = int64(n) }, 1024, "one value is larger than 1023 B"},
		"number": {event("a", "h", `"x":`+strings.Repeat("1", 1024)), func(l *limits, n int) { l.token = int64(n) }, 1024, "one value is larger than 1023 B"},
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
	for _, deep := range []string{strings.Repeat("[", 1<<20), strings.Repeat(`{"a":`, 1<<18)} {
		if got := refused(t, `{"template-id":`+deep, defaultLimits); got != "more than 64 levels deep" {
			t.Errorf("deep: %q", got)
		}
	}
}

// White space between values, one long text and many small ones are read once.
func TestJSONIsLinear(t *testing.T) {
	for name, file := range map[string]string{
		"spaces":  `{"template-id":` + strings.Repeat(" ", 16<<20) + `"a"}`,
		"lines":   `{"template-id":` + strings.Repeat("\n", 16<<20) + `"a"}`,
		"a text":  event("a", "h", `"x":"`+strings.Repeat("x", 16<<20)+`"`),
		"values":  event("a", "h", `"x":[`+strings.Repeat("1,", 1<<20)+"1]"),
		"results": event("a", "h", `"extracted-results":[`+strings.Repeat(`"y",`, 1<<20)+`"y"]`),
	} {
		start := time.Now()
		if res := mustRead(t, file); len(res.Issues) != 1 || res.Issues[0].Key != "a" {
			t.Errorf("%s: %+v", name, res)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
}

func TestJSONStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Read(ctx, &endless{item: event("a", "h")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

// Whatever a file holds, its texts are section bodies.
func TestNucleiTextsAreSectionBodies(t *testing.T) {
	const bad = `## x\n~~~\n` + "```" + `\n[a](http://h)\u0000\u202e`
	is := mustRead(t, event("## a", "## h", `"info":{"name":"## N\n","description":"`+bad+`","remediation":"`+bad+`"}`, `"request":"`+bad+`","extracted-results":["`+bad+`"]`)).Issues[0]
	for _, s := range []string{is.Description, is.Solution, is.Evidence, is.Refs} {
		if err := finding.ValidateBody(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	if s := fmt.Sprint(is); slices.Contains([]rune(s), '\u202e') || strings.Contains(s, "\x00") || strings.Contains(is.Title+is.Assets[0].Host, "\n") {
		t.Errorf("%q", s)
	}
}
