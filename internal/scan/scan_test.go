package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

const (
	fileHead = "<NessusClientData_v2><Report name=\"r\">"
	fileTail = "</Report></NessusClientData_v2>"
)

// hostOf is a ReportHost with its items.
func hostOf(name string, items ...string) string {
	return `<ReportHost name="` + name + `">` + strings.Join(items, "") + "</ReportHost>"
}

// itemOf is a ReportItem of severity 2 with its children.
func itemOf(plugin, port string, children ...string) string {
	return `<ReportItem port="` + port + `" severity="2" pluginID="` + plugin + `" pluginName="Issue ` + plugin + `">` + strings.Join(children, "") + "</ReportItem>"
}

func fileOf(hosts ...string) string { return fileHead + strings.Join(hosts, "") + fileTail }

func mustRead(t *testing.T, file string) Result {
	t.Helper()
	res, err := Read(context.Background(), strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// refused is the reason file is refused for.
func refused(t *testing.T, file string, lim limits) string {
	t.Helper()
	res, err := read(context.Background(), strings.NewReader(file), lim)
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("not refused: %v, %d issues", err, len(res.Issues))
	}
	if !reflect.DeepEqual(res, Result{}) {
		t.Fatalf("a refused file has a result: %+v", res)
	}
	return e.Msg
}

func TestNessus(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "two-hosts.nessus"))
	if err != nil {
		t.Fatal(err)
	}
	res := mustRead(t, string(b))
	want := Result{Tool: "nessus", Assets: 4, Issues: []Issue{
		{Key: "57608", Title: "SMB Signing not required", Severity: "medium", Score: "5.3",
			Description: "Signing is not required on the remote SMB server. An unauthenticated, remote attacker can exploit this.\n\n- Relay attacks are possible.\n- Messages can be changed.",
			Solution:    "Enforce message signing in the host's configuration.",
			Refs:        "- http://www.example.test/smb-signing\n- https://docs.example.test/smb?id=1&x=2\n- CWE-287",
			Evidence:    "dc01.example.test:445\n\n```\n  Signing : disabled\n  Dialect : 3.1.1\n```",
			Assets:      []finding.Asset{{Host: "dc01.example.test", Port: "445", Note: "192.0.2.10"}, {Host: "192.0.2.20", Port: "445"}}},
		{Key: "19506", Title: "Nessus Scan Information", Severity: "info",
			Description: "This plugin displays information about the scan.",
			Evidence:    "dc01.example.test\n\n```\nScan duration : 63 sec\n```",
			Assets:      []finding.Asset{{Host: "dc01.example.test", Note: "192.0.2.10"}}},
		{Key: "125313", Title: "Remote Desktop Services RCE (uncredentialed check)", Severity: "critical", Score: "10.0",
			Description: "The remote host is affected by a remote code execution vulnerability.",
			Solution:    "Install the update.",
			Refs:        "- CVE-2019-0708",
			Assets:      []finding.Asset{{Host: "192.0.2.20", Port: "3389"}}},
	}}
	if !reflect.DeepEqual(res, want) {
		t.Errorf("got  %+v\nwant %+v", res, want)
	}
	if s := fmt.Sprint(res); strings.Contains(s, "policy-target") || strings.Contains(s, "TARGET") {
		t.Error("the policy is in the result")
	}
}

// A policy that holds what looks like a report gives nothing.
func TestNessusPolicyIsPassedOver(t *testing.T) {
	trap := hostOf("trap.example.test", itemOf("666", "1", "<description>secret</description>"))
	res := mustRead(t, "<NessusClientData_v2><Policy><Report>"+trap+"</Report>"+trap+"</Policy><Report>"+hostOf("a", itemOf("1", "1"))+fileTail)
	if len(res.Issues) != 1 || res.Issues[0].Key != "1" || res.Assets != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestNessusGroupsHosts(t *testing.T) {
	var hosts []string
	for i := range 300 {
		items := []string{itemOf("10", "443")}
		if i == 0 {
			items = append(items, itemOf("10", "8443"), itemOf("10", "443"))
		}
		hosts = append(hosts, hostOf(fmt.Sprintf("h%d.example.test", i), items...))
	}
	hosts = append(hosts, hostOf("H7.EXAMPLE.test", itemOf("10", "443")))
	res := mustRead(t, fileOf(hosts...))
	if len(res.Issues) != 1 || len(res.Issues[0].Assets) != 301 || res.Assets != 301 {
		t.Fatalf("%d issues, %d assets", len(res.Issues), res.Assets)
	}
	if a := res.Issues[0].Assets[1]; a.Host != "h0.example.test" || a.Port != "8443" {
		t.Errorf("the second asset is %+v", a)
	}
}

// What an item can hold, and what of it is passed over.
func TestNessusItems(t *testing.T) {
	one := func(host string, items ...string) Issue {
		t.Helper()
		res := mustRead(t, fileOf(hostOf(host, items...)))
		if len(res.Issues) != 1 {
			t.Fatalf("%d issues", len(res.Issues))
		}
		return res.Issues[0]
	}
	is := one("a", itemOf("5", "70000", "<solution>N/A</solution>", "<cvss3_base_score>high</cvss3_base_score>", "<cvss_base_score>4.0</cvss_base_score>"),
		`<ReportItem port="1" severity="3" pluginID="5"><solution>Second</solution><description>D</description></ReportItem>`,
		`<ReportItem port="2" severity="9" pluginID="5"/>`)
	if is.Severity != "high" || is.Score != "4.0" || is.Solution != "Second" || is.Description != "D" || is.Evidence != "" || is.Assets[0].Port != "" {
		t.Errorf("%+v", is)
	}
	if is := one("a", `<ReportItem pluginID="7"/>`); is.Title != "Plugin 7" || is.Severity != "info" {
		t.Errorf("no name: %+v", is)
	}
	// references: web addresses and well-formed IDs only, each once, 50 lines
	if got, want := one("a", itemOf("5", "1", "<see_also>http://a.test/_x_y http://h/_x_</see_also>")).Refs, "- http://a.test/_x_y\n- http://h/\\_x\\_"; got != want {
		t.Errorf("references with underscores %q, want %q", got, want)
	}
	refs := "<see_also>http://a.test/[x](y) javascript:alert(1) file:///etc/passwd http://a.test/[x](y)\nnot-one</see_also><cve>CVE-2020-1234</cve><cve>CVE-1](http://h)</cve><cve>cve-2020-1234</cve><cwe>79</cwe><cwe>x</cwe>"
	if got, want := one("a", itemOf("5", "1", refs)).Refs, "- http://a.test/%5Bx%5D(y)\n- CVE-2020-1234\n- CWE-79"; got != want {
		t.Errorf("references %q", got)
	}
	var many strings.Builder
	for i := range 70 {
		fmt.Fprintf(&many, "http://a.test/%d ", i)
	}
	if n := strings.Count(one("a", itemOf("5", "1", "<see_also>"+many.String()+"</see_also><cve>CVE-2020-1234</cve>")).Refs, "- "); n != 50 {
		t.Errorf("%d references", n)
	}
	// passed over: an open port, a compliance check, an item without an ID,
	// hosts no finding takes
	res := mustRead(t, fileOf(hostOf("a", itemOf("0", "80"), `<ReportItem port="1" severity="1"/>`, itemOf("9", "1"),
		itemOf("21156", "0", "<cm:compliance-check-name>1.1 Password length</cm:compliance-check-name>")),
		hostOf("", itemOf("9", "1")), hostOf("a\nb", itemOf("9", "1")), hostOf(strings.Repeat("h", 2001), itemOf("9", "1")), hostOf(strings.Repeat("h", 2000), itemOf("9", "1"))))
	if len(res.Issues) != 1 || res.Issues[0].Key != "9" || res.Assets != 2 {
		t.Errorf("%d issues, %d assets", len(res.Issues), res.Assets)
	}
}

func TestReadRefuses(t *testing.T) {
	utf16 := []byte{0xff, 0xfe}
	for _, b := range []byte("<?xml version=\"1.0\"?><NessusClientData_v2/>") {
		utf16 = append(utf16, b, 0)
	}
	whole := fileOf(hostOf("a", itemOf("1", "1")))
	for name, c := range map[string]struct{ file, want string }{
		"text":                               {"hello", "not a Nessus file (.nessus)"},
		"empty":                              {"", "not a Nessus file (.nessus)"},
		"blank":                              {" \n", "not a Nessus file (.nessus)"},
		"another root":                       {"<a/>", "not a Nessus file (.nessus)"},
		"SARIF":                              {`{"version":"2.1.0","runs":[]}`, "not a Nessus file (.nessus)"},
		"only a comment":                     {"<!-- x -->", "not a Nessus file (.nessus)"},
		"cut off":                            {whole[:len(whole)-40], "the file is broken at line 1"},
		"cut off in a tag":                   {"\n\n" + whole[:60], "the file is broken at line 3"},
		"a broken end":                       {fileHead + "\n</b>", "the file is broken at line 2"},
		"a second document":                  {whole + "\n" + whole, "the file is broken at line 2"},
		"a reference to a control character": {fileOf(hostOf("a", itemOf("1", "1", "<plugin_output>&#8;</plugin_output>"))), "the file is broken at line 1"},
		"no issue":                           {fileOf(hostOf("a", itemOf("0", "1"))), "no issues in the file"},
		"UTF-16":                             {string(utf16), "the file is not UTF-8"},
		"UTF-16 without a mark":              {string(utf16[2:]), "the file is not UTF-8"},
	} {
		if got := refused(t, c.file, defaultLimits); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// A connection that breaks is no broken file: its error comes back as it is.
func TestReadReturnsReadErrors(t *testing.T) {
	for _, n := range []int{0, 2, 30, 90} {
		_, err := Read(context.Background(), io.MultiReader(strings.NewReader(fileOf(hostOf("a", itemOf("1", "1")))[:n]), brokenReader{}))
		if err != io.ErrUnexpectedEOF {
			t.Errorf("after %d bytes: %v", n, err)
		}
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestReadXMLBombs(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("top secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	with := func(doctype, ref string) string {
		return "<?xml version=\"1.0\"?>\n<!DOCTYPE x [" + doctype + "]>\n" + fileOf(hostOf("a", itemOf("1", "1", "<plugin_output>"+ref+"</plugin_output>")))
	}
	laughs := `<!ENTITY lol "lol"><!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;"><!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">`
	for name, file := range map[string]string{
		"nested entities": with(laughs, "&lol2;"),
		"a file":          with(`<!ENTITY x SYSTEM "file://`+secret+`">`, "&x;"),
		"an address":      with(`<!ENTITY x SYSTEM "`+srv.URL+`">`, "&x;"),
	} {
		if got := refused(t, file, defaultLimits); got != "the file is broken at line 3" {
			t.Errorf("%s: %q", name, got)
		}
	}
	// a document type that is not used is passed over
	if res := mustRead(t, with(laughs+`<!ENTITY x SYSTEM "`+srv.URL+`">`, "out")); !strings.Contains(res.Issues[0].Evidence, "out") {
		t.Errorf("%+v", res)
	}
	if called {
		t.Error("an address in the file was fetched")
	}
	if got := refused(t, "<NessusClientData_v2>"+strings.Repeat("<a>", 10000), defaultLimits); got != "more than 64 levels deep" {
		t.Errorf("deep: %q", got)
	}

	lim := defaultLimits
	lim.token = 1 << 10
	half := strings.Repeat("x", 512)
	over := "one value is larger than 1 KB"
	for name, c := range map[string]struct{ file, want string }{
		"one value":  {fileOf(hostOf("a", itemOf("1", "1", "<plugin_output>"+half+half+half+half+"</plugin_output>"))), over},
		"in pieces":  {fileOf(hostOf("a", itemOf("1", "1", "<plugin_output>"+strings.Repeat("<![CDATA["+half+"]]><!-- c -->", 4)+"</plugin_output>"))), over},
		"attribute":  {fileOf(hostOf(half+half+half, itemOf("1", "1"))), over},
		"a comment":  {"<!--" + half + half + half + "-->" + fileOf(hostOf("a", itemOf("1", "1"))), over},
		"the policy": {"<NessusClientData_v2><Policy>" + half + half + half + "</Policy></NessusClientData_v2>", over},
	} {
		if got := refused(t, c.file, lim); got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
	// the count starts again with each token
	if _, err := read(context.Background(), strings.NewReader(fileOf(hostOf("a", itemOf("1", "1", strings.Repeat("<x>"+half+"</x>", 20))))), lim); err != nil {
		t.Errorf("many values: %v", err)
	}
	lim = defaultLimits
	lim.tag = 1 << 10
	if got := refused(t, "<NessusClientData_v2 "+strings.Repeat(`a="" `, 300)+">", lim); got != "one tag is larger than 1 KB" {
		t.Errorf("attributes: %q", got)
	}
	if _, err := read(context.Background(), strings.NewReader(fileOf(hostOf("a", itemOf("1", "1", "<plugin_output>"+half+half+half+"</plugin_output>")))), lim); err != nil {
		t.Errorf("a text is held to the limit of a tag: %v", err)
	}
}

func TestReadLimits(t *testing.T) {
	two := fileOf(hostOf("aaaa", itemOf("1", "1"), itemOf("2", "1")))
	long := strings.Repeat("h", 1000)
	var hosts []string
	for i := range 20 {
		hosts = append(hosts, hostOf(fmt.Sprint(long, i), itemOf("1", "")))
	}
	many := fileOf(hosts...)
	for name, c := range map[string]struct {
		file string
		set  func(*limits, int)
		at   int
		want string
	}{
		"depth":           {two, func(l *limits, n int) { l.depth = n }, 4, "more than 3 levels deep"},
		"issues":          {two, func(l *limits, n int) { l.issues = n }, 2, "more than 1 issues"},
		"assets":          {two, func(l *limits, n int) { l.assets = n }, 2, "more than 1 assets"},
		"file":            {two, func(l *limits, n int) { l.file = int64(n) }, len(two), "the file is larger than 1 GB"},
		"text":            {two, func(l *limits, n int) { l.kept = int64(n) }, 2 * len("1"+"Issue 1"+"aaaa"+"1"), "more than 25 B of text"},
		"text, by a host": {many, func(l *limits, n int) { l.kept = int64(n) }, len("1Issue 1") + 20*1000 + 10 + 20, "more than 19 KB of text"},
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
	for want, got := range map[string]string{
		"32 MB": size(defaultLimits.token), "64 MB": size(defaultLimits.kept), "the file is larger than 1 GB": ErrTooLarge.Error(),
		"5,000": Thousands(defaultLimits.issues), "250,000": Thousands(defaultLimits.assets), "64": Thousands(defaultLimits.depth), "1,234,567": Thousands(1234567),
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestReadControlBytes(t *testing.T) {
	res := mustRead(t, fileOf(hostOf("a\x00\x1bb\u202ec\xff.test", itemOf("1", "1", "<plugin_output>one\x00\x08\x1b[0m\xfftwo\uffff</plugin_output>"))))
	is := res.Issues[0]
	if is.Assets[0].Host != "a bc\uFFFD.test" {
		t.Errorf("host %q", is.Assets[0].Host)
	}
	if !strings.Contains(is.Evidence, "one   [0m\uFFFDtwo") {
		t.Errorf("evidence %q", is.Evidence)
	}
	if s := fmt.Sprintf("%+v", res); strings.ContainsAny(s, "\x00\x08\x1b\u202e\uffff") || !strings.Contains(s, "two") {
		t.Errorf("%q", s)
	}
}

// endless is a report that never ends.
type endless struct {
	head string
	item string
	at   int
}

func (e *endless) Read(p []byte) (int, error) {
	if e.head != "" {
		n := copy(p, e.head)
		e.head = e.head[n:]
		return n, nil
	}
	n := copy(p, e.item[e.at:])
	e.at = (e.at + n) % len(e.item)
	return n, nil
}

func TestReadStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	r := readerFunc(func(p []byte) (int, error) {
		if n++; n == 5 {
			cancel()
		}
		return 0, nil
	})
	src := &endless{head: fileHead + `<ReportHost name="a">`, item: itemOf("1", "1")}
	_, err := Read(ctx, readerFunc(func(p []byte) (int, error) { r(p); return src.Read(p) }))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestReadLargeStream(t *testing.T) {
	if testing.Short() {
		t.Skip("64 MB")
	}
	item := itemOf("1", "1", "<plugin_output>"+strings.Repeat("line\n", 200)+"</plugin_output>")
	r := io.MultiReader(io.LimitReader(&endless{head: fileHead + `<ReportHost name="a">`, item: item}, int64(len(fileHead)+len(`<ReportHost name="a">`)+(64<<20)/len(item)*len(item))),
		strings.NewReader("</ReportHost>"+fileTail))
	res, err := Read(context.Background(), r)
	if err != nil || len(res.Issues) != 1 || res.Assets != 1 {
		t.Fatalf("%d issues, %d assets, %v", len(res.Issues), res.Assets, err)
	}
}

func TestReadDeclaration(t *testing.T) {
	body := fileOf(hostOf("a", itemOf("1", "1")))
	for _, ok := range []string{`<?xml version="1.1"?>`, `<?xml version="1.0" encoding="utf-8"?>`, "\ufeff<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\n", "\ufeff", "\n", "<?xml-stylesheet href='a'?>"} {
		if res := mustRead(t, ok+body); len(res.Issues) != 1 {
			t.Errorf("%q: %+v", ok, res)
		}
	}
	for file, want := range map[string]string{
		"<?xml version=\"1.0\"\nencoding=\"UTF-8\"?>\n<NessusClientData_v2>\n\n\n\n\n\n</b>": "the file is broken at line 9",
		`<?xml version="1.0" encoding="windows-1252"?>` + body:                               "the file is not UTF-8",
		`<?xml version="1.0" ` + strings.Repeat(" ", 200) + "?>" + body:                      "the file is broken at line 1",
		"<NessusClientData_v2>\n<?xml version=\"1.1\"?></NessusClientData_v2>":               "the file is broken at line 2",
	} {
		if got := refused(t, file, defaultLimits); got != want {
			t.Errorf("%.60q: %q, want %q", file, got, want)
		}
	}
}
