package scan

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
)

// With a byte order mark, semicolons and a value over two lines, as a
// spreadsheet writes it.
func TestCSV(t *testing.T) {
	file := fixture(t, "three-rows.csv")
	if !strings.HasPrefix(file, "\ufeffID;") {
		t.Fatalf("the fixture begins %.8q", file)
	}
	want := Result{Tool: "csv", Assets: 3, Issues: []Issue{
		{Key: "T-1", Title: "Old TLS version", Severity: "high", Description: "TLS 1.0 is on. It is old; turn it off.", Solution: "Use TLS 1.3.",
			Refs: "- https://docs.example.test/tls\n- CVE-2099-0002\n- CWE-327", Evidence: "www.example.test:443\n\n```\nTLSv1.0 : \"enabled\"\n```",
			Assets: []finding.Asset{{Host: "www.example.test", Port: "443"}, {Host: "mail.example.test", Port: "993"}}},
		{Key: "default password", Title: "Default Password", Severity: "critical", Assets: []finding.Asset{{URL: "https://admin.example.test/login"}}},
	}}
	for name, f := range map[string]string{"LF": file, "CRLF": strings.ReplaceAll(file, "\n", "\r\n"), "no last break": strings.TrimSpace(file)} {
		if res := mustRead(t, f); !reflect.DeepEqual(res, want) {
			t.Errorf("%s:\ngot  %+v\nwant %+v", name, res, want)
		}
	}
}

func TestCSVRows(t *testing.T) {
	one := func(file string) Issue {
		t.Helper()
		res := mustRead(t, file)
		if len(res.Issues) != 1 {
			t.Fatalf("%q: %d issues", file, len(res.Issues))
		}
		return res.Issues[0]
	}
	// columns in any order and letter case, one is enough
	if is := one("title\nA b"); is.Key != "a b" || is.Title != "A b" || is.Severity != "info" || len(is.Assets) != 0 {
		t.Errorf("%+v", is)
	}
	if is := one(" HOST ,\"Title\"\n h , A \n"); is.Title != "A" || is.Assets[0] != (finding.Asset{Host: "h"}) {
		t.Errorf("%+v", is)
	}
	// the title tells rows without an ID apart, in any letter case
	if is := one("title,host\nA,h\n a ,g\n"); is.Title != "A" || len(is.Assets) != 2 {
		t.Errorf("%+v", is)
	}
	for in, want := range map[string]string{"Critical": "critical", "HIGH": "high", "medium": "medium", "low": "low", "Info": "info", "Informational": "info", "": "info"} {
		if is := one("title,severity\nA," + in + "\n"); is.Severity != want {
			t.Errorf("severity %q is %q", in, is.Severity)
		}
	}
	for in, want := range map[string]finding.Asset{
		"h,,":                 {Host: "h"},
		"h,443,":              {Host: "h", Port: "443"},
		"h,0,":                {Host: "h"},
		",8443,https://a.b/x": {URL: "https://a.b/x", Port: "8443"},
		"h,1,https://a.b/x":   {Host: "h", Port: "1", URL: "https://a.b/x"},
		"src/a.go,,":          {Host: "src/a.go"},
	} {
		if is := one("title,host,port,url\nA," + in); len(is.Assets) != 1 || is.Assets[0] != want {
			t.Errorf("%s: %+v, want %+v", in, is.Assets, want)
		}
	}
	// port 0 is none, and marks between references are no words
	if is := one("title,port,references\nA,0,\"cwe-79; CVE-2099-0002,A03:2021 - https://a.test/y;\"\n"); is.Refs != "- https://a.test/y\n- CVE-2099-0002\n- CWE-79\n- A03:2021" {
		t.Errorf("%+v", is)
	}
	// a line without a value is no row
	if is := one("title,host\n,\n\nA,h\n , \n"); len(is.Assets) != 1 {
		t.Errorf("%+v", is)
	}
	// the evidence stands as it is written, and what it looks like is no markup
	is := one("title,evidence,description\nA,\"Cookie: a=b\n## x\n```\",\"## x\n```\"\n")
	if is.Evidence != "````\nCookie: a=b\n## x\n```\n````" || is.Description != "\\## x \\`\\`\\`" {
		t.Errorf("%q, %q", is.Evidence, is.Description)
	}
}

func TestCSVRefused(t *testing.T) {
	const none, noRef = "not a Nessus, Burp, Nmap, Nuclei, SARIF or CSV file", "line 2: references must be links or CVE, CWE and OWASP IDs"
	for name, c := range map[string]struct{ file, want string }{
		"other columns":          {"name,risk\na,b\n", none},
		"no title":               {"host,severity\na,high\n", "no column title"},
		"an unknown column":      {"title,Owner\na,b\n", "unknown column: Owner"},
		"markup in a column":     {"title,\"<b>\u202e\nx\"\na,b\n", "unknown column: <b>"},
		"a column twice":         {"title,Title\na,b\n", "column title is there twice"},
		"a column with no name":  {"title,\na,b\n", "a column has no name"},
		"no row":                 {"title\n", "no issues in the file"},
		"a row too short":        {"title,host\na,b\nc\n", "line 3: not as many values as columns"},
		"a row without title":    {"\n\ntitle,host\na,b\n,c\n", "line 5: no title"},
		"a severity":             {"title,severity\na,high\n\"b\nc\",Severe\n", "line 3: unknown severity"},
		"a port":                 {"title,host,port\na,b,http\n", "line 2: port must be 1 to 65535"},
		"a URL":                  {"title,url\na,a.test/x\n", "line 2: URL needs a scheme and a host"},
		"a port alone":           {"title,host,port\na,b,1\na,,443\n", "line 3: port needs a host or a URL"},
		"another reference":      {"title,references\na,RFC 5246\n", noRef},
		"one beside others":      {"title,references\na,\"CWE-79, https://a.test/x wiki/tls\"\n", noRef},
		"a link of another kind": {"title,references\na,ftp://a.test/x\n", noRef},
		"a long host":            {"title,host\na," + strings.Repeat("h", maxHost+1) + "\n", "line 2: host is too long"},
		"a quote":                {"title,host\na,b\"c\n", "the file is broken at line 2"},
		"an open quote":          {"title,host\na,b\nc,\"d\n", "the file is broken at line 3"},
		"another encoding":       {"title,host\nCaf\xe9,h\n", "the file is not UTF-8"},
		"another in the names":   {"title,h\xf6st\na,h\n", "the file is not UTF-8"},
		"a file of commas":       {"title" + strings.Repeat(",", 1000), "a column has no name"},
		"a row of commas":        {"title\na" + strings.Repeat(",", 1000), "line 2: not as many values as columns"},
	} {
		if got := refused(t, c.file, defaultLimits); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	good := "title,host\na,b\nc,d\n"
	for n := range len(good) {
		if _, err := Read(context.Background(), io.MultiReader(strings.NewReader(good[:n]), brokenReader{})); err != io.ErrUnexpectedEOF {
			t.Errorf("after %d bytes: %v", n, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Read(ctx, strings.NewReader(good)); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}
}

func TestCSVLimits(t *testing.T) {
	two := "title,host\na,h1\nb,h2\n"
	for name, c := range map[string]struct {
		file string
		set  func(*limits, int)
		at   int
		want string
	}{
		"issues":         {two, func(l *limits, n int) { l.issues = n }, 2, "more than 1 issues"},
		"assets":         {two, func(l *limits, n int) { l.assets = n }, 2, "more than 1 assets"},
		"file":           {two, func(l *limits, n int) { l.file = int64(n) }, len(two), "the file is larger than 1 GB"},
		"text":           {two, func(l *limits, n int) { l.kept = int64(n) }, 2 * len("aah1"), "more than 7 B of text"},
		"row":            {"title\n" + strings.Repeat("a", 1024), func(l *limits, n int) { l.token = int64(n) }, 1024, "one row is larger than 1023 B"},
		"row, in quotes": {"title\n\"" + strings.Repeat("\n", 1021) + "a\"", func(l *limits, n int) { l.token = int64(n) }, 1024, "one row is larger than 1023 B"},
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
	// a row of millions of values is refused before they are in memory
	start := time.Now()
	if got := refused(t, "title\n"+strings.Repeat(",", 30<<20), defaultLimits); got != "line 2: not as many values as columns" {
		t.Errorf("commas: %q", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("it took %v", d)
	}
}
