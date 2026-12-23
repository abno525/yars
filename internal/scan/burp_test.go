package scan

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
)

// burpIssue is an issue of a Burp file with its other children.
func burpIssue(typ, name, path string, children ...string) string {
	return "<issue><type>" + typ + "</type><name>" + name + `</name><host ip="192.0.2.1">https://a.test</host><path>` + path + "</path>" + strings.Join(children, "") + "</issue>"
}

func burpOf(issues ...string) string { return "<issues>" + strings.Join(issues, "") + "</issues>" }

func oneBurp(t *testing.T, issues ...string) Issue {
	t.Helper()
	res := mustRead(t, burpOf(issues...))
	if len(res.Issues) != 1 {
		t.Fatalf("%d issues", len(res.Issues))
	}
	return res.Issues[0]
}

func TestBurp(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "three-issues.xml"))
	if err != nil {
		t.Fatal(err)
	}
	res := mustRead(t, string(b))
	want := Result{Tool: "burp", Assets: 4, Issues: []Issue{
		{Key: "1049088", Title: "SQL injection", Severity: "high",
			Description: "SQL injection arises when user data is put into a query.\n\nIt can allow:\n\n- reading all data\n- changing it",
			Solution:    "Use `PreparedStatement`.",
			Refs:        "- https://docs.example.test/sql-injection\n- CWE-89",
			Evidence: "https://shop.example.test/shop\n\nThe id parameter is vulnerable.\n\nThe payload ' was sent.\n\n" +
				"```\nGET /shop?id=1 HTTP/1.1\nHost: shop.example.test\nCookie: sid=[REDACTED]\n```\n\n" +
				"```\nHTTP/1.1 500 Internal Server Error\nSet-Cookie: sid=[REDACTED]; Path=/\n\nsyntax error\n```",
			Assets: []finding.Asset{{URL: "https://shop.example.test/shop", Note: "192.0.2.10"}, {URL: "https://shop.example.test/cart", Note: "192.0.2.10"}}},
		{Key: "5244416", Title: "Cookie without HttpOnly flag set", Severity: "info",
			Description: "The cookie sid has no HttpOnly flag.", Solution: "Set the flag.",
			Assets: []finding.Asset{{URL: "http://www.example.test:8080/", Note: "192.0.2.11"}}},
		{Key: "134217728:Old library", Title: "Old library", Severity: "medium", Description: "lib.js 1.0 is old.",
			Assets: []finding.Asset{{URL: "https://shop.example.test/static/lib.js"}}},
	}}
	if !reflect.DeepEqual(res, want) {
		t.Errorf("got  %+v\nwant %+v", res, want)
	}
}

// The issues of extensions have one type for all: their names tell them apart.
func TestBurpExtensionIssues(t *testing.T) {
	res := mustRead(t, burpOf(burpIssue("134217728", "One", "/1"), burpIssue("134217728", "Two", "/2"), burpIssue("134217728", "One", "/3"),
		burpIssue("", "One", "/4"), burpIssue("7", "One", "/5"), burpIssue("7", "Another name", "/6")))
	var got []string
	for _, is := range res.Issues {
		got = append(got, fmt.Sprint(is.Key, " ", len(is.Assets)))
	}
	if want := []string{"134217728:One 2", "134217728:Two 1", ":One 1", "7 2"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestBurpItems(t *testing.T) {
	for sev, want := range map[string]string{"High": "high", "medium": "medium", " Low ": "low", "Information": "info", "": "info", "Grave": "info"} {
		if is := oneBurp(t, burpIssue("1", "A", "/", "<severity>"+sev+"</severity>")); is.Severity != want {
			t.Errorf("severity %q is %q", sev, is.Severity)
		}
	}
	if is := oneBurp(t, burpIssue("1", "A", "/", "<severity>Low</severity>"), burpIssue("1", "A", "/", "<severity>High</severity>")); is.Severity != "high" || len(is.Assets) != 1 {
		t.Errorf("the highest of two: %+v", is)
	}
	if got := refused(t, burpOf(burpIssue("1", "A", "/", "<severity>False Positive</severity>"), "<issue/>", burpIssue("", "", "/")), defaultLimits); got != "no issues in the file" {
		t.Errorf("only false positives: %q", got)
	}
	if is := oneBurp(t, burpIssue("12", "", "/")); is.Title != "Issue 12" {
		t.Errorf("no name: %+v", is)
	}
	// the address: whole when it is one, else the host's, else no asset and no issue
	for path, want := range map[string]string{
		"/a?b=c&amp;d=%20": "https://a.test/a?b=c&d=%20", "": "https://a.test", "/%zz": "https://a.test",
		"/" + strings.Repeat("p", 3000): "https://a.test", "/a\u202eb": "https://a.test/ab",
	} {
		if is := oneBurp(t, burpIssue("1", "A", path)); is.Assets[0].URL != want {
			t.Errorf("path %.20q: %.60q", path, is.Assets[0].URL)
		}
	}
	for _, host := range []string{"", "a.test", "javascript:alert(1)", "ftp://a.test", "https://"} {
		if got := refused(t, "<issues><issue><type>1</type><name>A</name><host>"+host+"</host><path>/</path></issue></issues>", defaultLimits); got != "no issues in the file" {
			t.Errorf("host %q: %q", host, got)
		}
	}
	// the evidence is of the first that has one; its detail is not said twice
	is := oneBurp(t, burpIssue("1", "A", "/1"), burpIssue("1", "A", "/2", "<issueDetail>detail</issueDetail>", "<requestresponse><request>GET /2</request></requestresponse>"),
		burpIssue("1", "A", "/3", "<issueDetail>other</issueDetail>"))
	if is.Description != "detail" || is.Evidence != "https://a.test/2\n\n```\nGET /2\n```" {
		t.Errorf("%+v", is)
	}
	is = oneBurp(t, burpIssue("1", "A", "/1", "<references>&lt;a href='javascript:x'&gt;a&lt;/a&gt; https://b.test/x_y &lt;a href=\"https://b.test/?a=1&amp;amp;b=2\"&gt;https://b.test/?a=1&amp;amp;b=2&lt;/a&gt;</references>",
		"<vulnerabilityClassifications>CWE-79: x, cwe-80, CWE-79</vulnerabilityClassifications>"))
	if want := "- https://b.test/x_y\n- https://b.test/?a=1&b=2\n- CWE-79\n- CWE-80"; is.Refs != want {
		t.Errorf("references %q, want %q", is.Refs, want)
	}
	// what stands elsewhere is no issue
	res := mustRead(t, "<issues><x>"+burpIssue("2", "B", "/")+"</x>"+burpIssue("1", "A", "/", "<x><name>C</name></x>")+"</issues>")
	if len(res.Issues) != 1 || res.Issues[0].Title != "A" {
		t.Errorf("%+v", res)
	}
}

func TestBurpMessages(t *testing.T) {
	coded := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for name, c := range map[string]struct{ in, want string }{
		"a text":        {coded("HTTP/1.1 200 OK\r\nA: b\r\n\r\nCookie: x=y\r\n"), "HTTP/1.1 200 OK\nA: b\n\nCookie: x=y"},
		"in lines":      {coded("HTTP/1.1 200 OK\r\n\r\n")[:9] + "\r\n " + coded("HTTP/1.1 200 OK\r\n\r\n")[9:], "HTTP/1.1 200 OK"},
		"no text":       {coded("HTTP/1.1 200 OK\r\nSet-Cookie: a=b\r\n\r\n" + strings.Repeat("\x89PNG", 301)), "HTTP/1.1 200 OK\nSet-Cookie: a=[REDACTED]\n\n[1,204 bytes]"},
		"after another": {coded("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nSet-Cookie: a=b\r\n\r\n\xff"), "HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\nSet-Cookie: a=[REDACTED]\n\n[1 bytes]"},
		"longer than held": {coded("HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("\xff", 1<<20)),
			"HTTP/1.1 200 OK\n\n[1,048,576 bytes]"},
		"broken":      {coded("GET /a HTTP/1.1") + "!AAAA", "GET /a HTTP/1.1"},
		"no head end": {coded("GET / HTTP/1.1\r\nCookie: a=b"), "GET / HTTP/1.1\nCookie: a=[REDACTED]"},
	} {
		is := oneBurp(t, burpIssue("1", "A", "/", `<requestresponse><request base64="true">`+c.in+"</request></requestresponse>"))
		if want := "https://a.test/\n\n```\n" + c.want + "\n```"; is.Evidence != want {
			t.Errorf("%s: %q, want %q", name, is.Evidence, want)
		}
	}
	// a text cut in the middle of a character is still a text
	long := oneBurp(t, burpIssue("1", "A", "/", `<requestresponse><response base64="true">`+coded("HTTP/1.1 200 OK\r\n\r\n"+strings.Repeat("é", 1<<18))+"</response></requestresponse>")).Evidence
	if strings.Contains(long, "bytes]") || !strings.HasSuffix(long, "é\n[cut]\n```") {
		t.Errorf("a long text ends %q", long[len(long)-20:])
	}
	// a value is masked before the text is cut
	cookie := oneBurp(t, burpIssue("1", "A", "/", "<requestresponse><request>GET /"+strings.Repeat("x", maxCode-20)+" HTTP/1.1\nCookie: a="+strings.Repeat("s3cret", 1000)+"</request></requestresponse>")).Evidence
	if strings.Contains(cookie, "s3") {
		t.Error("a cut value is not masked")
	}
}

func TestMaskHeaders(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"a request", "GET /?token=t HTTP/1.1\r\nCookie: a=1; b=\"2\"; c=\r\nHost: h\r\n\r\nCookie: a=1", "GET /?token=t HTTP/1.1\nCookie: a=[REDACTED]; b=[REDACTED]; c=\nHost: h\n\nCookie: a=1"},
		{"a value without a name", "\nX\ncookie: s3cret; a=b=c", "X\ncookie: [REDACTED]; a=[REDACTED]"},
		{"attributes", "H\nSet-Cookie: a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=5; Domain=h; path=/; Secure; HttpOnly; SameSite=Lax; Partitioned; Priority=High",
			"H\nSet-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=5; Domain=h; path=/; Secure; HttpOnly; SameSite=Lax; Partitioned; Priority=High"},
		{"an attribute nobody knows", "H\nSet-Cookie: a=1; b=2; s3cret", "H\nSet-Cookie: a=[REDACTED]; b=[REDACTED]; [REDACTED]"},
		{"two cookies in one header", "H\nSet-Cookie: a=1; Secure, b=2; Expires=Wed, 21 Oct 2026 07:28:00 GMT, c=3; Path=/", "H\nSet-Cookie: a=[REDACTED]; Secure, b=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT, c=[REDACTED]; Path=/"},
		{"schemes", "H\nAuthorization: Basic YTpi\nPROXY-AUTHORIZATION: Digest username=\"u\", response=\"r\"\nAuthorization: s3cret\nAuthorization: a:b c\nAuthorization:",
			"H\nAuthorization: Basic [REDACTED]\nPROXY-AUTHORIZATION: Digest [REDACTED]\nAuthorization: [REDACTED]\nAuthorization: [REDACTED]\nAuthorization:"},
		{"folded", "H\r\nAuthorization:\r\n Bearer\r\n\ts3cret\r\nCookie: a=1;\r\n b=2\r\nX: 1\r\n 2", "H\nAuthorization: Bearer [REDACTED]\nCookie: a=[REDACTED]; b=[REDACTED]\nX: 1\n 2"},
		{"a line that belongs to the one before", "H\nCookie: a=1\ns3cret\nHost: h", "H\nCookie: a=[REDACTED]\nHost: h"},
		{"spaces before the colon", "H\nCookie : a=1", "H\nCookie: a=[REDACTED]"},
		{"no first line", "Cookie: a=1", "Cookie: a=[REDACTED]"},
		{"line breaks that are none in a head", "H\nX: 1\u2028\u2028\nCookie: a=1\u0085\u0085b=2\r\r\nAuthorization: s3cret", "H\nX: 1\nCookie: a=[REDACTED]\nAuthorization: [REDACTED]"},
		{"control characters in a name", "H\nCoo\x00kie: a=1", "H\nCookie: a=[REDACTED]"},
		{"a second head", "HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\nSet-Cookie: a=1\n\nSet-Cookie: a=1", "HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\nSet-Cookie: a=[REDACTED]\n\nSet-Cookie: a=1"},
		{"empty", "\r\n", ""},
	} {
		got := maskHeaders(c.in)
		lines := strings.Split(got, "\n")
		for i := range lines {
			lines[i] = strings.TrimRight(lines[i], " ")
		}
		if got = strings.Join(lines, "\n"); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// A head of many short lines is read once.
func TestMaskHeadersIsLinear(t *testing.T) {
	start := time.Now()
	for _, one := range []string{"\n a", ";", ";a", ", a=b", "\nCookie: a", "\n\nHTTP/", "="} {
		maskHeaders("H\nSet-Cookie: a=1; Path=/" + strings.Repeat(one, maxHeld/len(one)))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("it took %v", d)
	}
}

// The document type Burp writes is passed over; an entity in it is not used.
func TestBurpDoctype(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "three-issues.xml"))
	if err != nil {
		t.Fatal(err)
	}
	file := strings.Replace(string(b), "<!ELEMENT issues (issue*)>", `<!ELEMENT issues (issue*)><!ENTITY x "expanded">`, 1)
	if file == string(b) {
		t.Fatal("no document type in the fixture")
	}
	if res := mustRead(t, file); len(res.Issues) != 3 {
		t.Errorf("%d issues", len(res.Issues))
	}
	if got := refused(t, strings.Replace(file, "<severity>High", "<severity>&x;", 1), defaultLimits); !strings.HasPrefix(got, "the file is broken at line ") {
		t.Errorf("%q", got)
	}
}

func TestBurpLimits(t *testing.T) {
	two := burpOf(burpIssue("1", "A", "/1"), burpIssue("2", "B", "/2"))
	for name, c := range map[string]struct {
		file string
		set  func(*limits)
		want string
	}{
		"depth":     {"<issues>" + strings.Repeat("<a>", 100), func(*limits) {}, "more than 64 levels deep"},
		"issues":    {two, func(l *limits) { l.issues = 1 }, "more than 1 issues"},
		"assets":    {two, func(l *limits) { l.assets = 1 }, "more than 1 assets"},
		"addresses": {two, func(l *limits) { l.kept = 2*int64(len("1Ahttps://a.test/1192.0.2.1")) - 1 }, "more than 53 B of text"},
		"value": {burpOf(burpIssue("1", "A", "/", "<requestresponse><request>"+strings.Repeat("x", 2000)+"</request></requestresponse>")),
			func(l *limits) { l.token = 1 << 10 }, "one value is larger than 1 KB"},
		"a second document": {two + two, func(*limits) {}, "the file is broken at line 1"},
	} {
		lim := defaultLimits
		c.set(&lim)
		if got := refused(t, c.file, lim); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
