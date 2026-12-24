package scan

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// nmapPortOf is an open port of a host with its other children.
func nmapPortOf(protocol, id string, children ...string) string {
	return `<port protocol="` + protocol + `" portid="` + id + `"><state state="open"/>` + strings.Join(children, "") + "</port>"
}

// nmapHost is a host at an address with its ports.
func nmapHost(addr string, ports ...string) string {
	return `<host><address addr="` + addr + `" addrtype="ipv4"/><ports>` + strings.Join(ports, "") + "</ports></host>"
}

func nmapOf(hosts ...string) string { return "<nmaprun>" + strings.Join(hosts, "") + "</nmaprun>" }

func oneNmap(t *testing.T, hosts ...string) Issue {
	t.Helper()
	res := mustRead(t, nmapOf(hosts...))
	if len(res.Issues) != 1 {
		t.Fatalf("%d issues: %+v", len(res.Issues), res.Issues)
	}
	return res.Issues[0]
}

func TestNmap(t *testing.T) {
	res := mustRead(t, fixture(t, "three-hosts.xml"))
	want := Result{Tool: "nmap", Assets: 5, Issues: []Issue{
		{Key: "22/tcp ssh", Title: "Open port 22/tcp (ssh)", Severity: "info",
			Evidence: "mail.example.test:22\n\n```\nOpenSSH 8.9p1 (protocol 2.0)\n```",
			Assets:   []finding.Asset{{Host: "mail.example.test", Port: "22", Note: "192.0.2.10"}, {Host: "192.0.2.20", Port: "22", Note: "files.example.test"}}},
		{Key: "443/tcp ssl/http", Title: "Open port 443/tcp (ssl/http)", Severity: "info",
			Evidence: "mail.example.test:443\n\n```\nnginx\n```",
			Assets:   []finding.Asset{{Host: "mail.example.test", Port: "443", Note: "192.0.2.10"}}},
		{Key: "8081/tcp", Title: "Open port 8081/tcp", Severity: "info",
			Assets: []finding.Asset{{Host: "192.0.2.20", Port: "8081", Note: "files.example.test"}}},
		{Key: "53/udp domain", Title: "Open port 53/udp (domain)", Severity: "info",
			Assets: []finding.Asset{{Host: "192.0.2.20", Port: "53", Note: "files.example.test"}}},
	}}
	if !reflect.DeepEqual(res, want) {
		t.Errorf("got  %+v\nwant %+v", res, want)
	}
}

// What a host and a port can hold, and what of them is passed over.
func TestNmapItems(t *testing.T) {
	const ssh = `<service name="ssh"/>`
	// the evidence is of the first host whose version is known
	is := oneNmap(t, nmapHost("192.0.2.1", nmapPortOf("tcp", "22", ssh), nmapPortOf("tcp", "022", ssh)),
		nmapHost("192.0.2.2", nmapPortOf("tcp", "22", `<service name="ssh" version="2"/>`)), nmapHost("192.0.2.3", nmapPortOf("tcp", "22", `<service name="ssh" product="X"/>`)))
	if len(is.Assets) != 3 || is.Evidence != "192.0.2.2:22\n\n```\n2\n```" {
		t.Errorf("%+v", is)
	}
	// which name a host has: the one that was scanned
	for in, want := range map[string]finding.Asset{
		`<address addr="2001:db8::1" addrtype="ipv6"/>`:                                                                                  {Host: "2001:db8::1", Port: "22"},
		`<address addr="00:00:5E:00:53:01" addrtype="mac"/><address addr="192.0.2.1" addrtype="ipv4"/>`:                                  {Host: "192.0.2.1", Port: "22"},
		`<address addr="192.0.2.1"/><hostnames><hostname name="p.test" type="PTR"/><hostname name="q.test" type="PTR"/></hostnames>`:     {Host: "192.0.2.1", Port: "22", Note: "p.test"},
		`<address addr="192.0.2.1"/><hostnames><hostname name="p.test" type="PTR"/><hostname name="u.test" type="user"/></hostnames>`:    {Host: "u.test", Port: "22", Note: "192.0.2.1"},
		`<hostnames><hostname name="p.test" type="PTR"/></hostnames>`:                                                                    {Host: "p.test", Port: "22"},
		`<address addr="192.0.2.1"/><hostnames><hostname name="` + strings.Repeat("h", maxHost+1) + `" type="user"/></hostnames>`:        {Host: "192.0.2.1", Port: "22"},
		`<address addr="192.0.2.1"/><hostnames><hostname name="a&#x202e;b.test" type="user"/></hostnames>`:                               {Host: "ab.test", Port: "22", Note: "192.0.2.1"},
		`<address addr="192.0.2.1"/><x><address addr="192.0.2.9"/><hostname name="x.test" type="user"/></x><hostname name="y.test"/>`:    {Host: "192.0.2.1", Port: "22"},
		`<address addr="192.0.2.1"/><hostnames><hostname name="192.0.2.1" type="user"/><hostname name="p.test" type="PTR"/></hostnames>`: {Host: "192.0.2.1", Port: "22"},
	} {
		is := oneNmap(t, "<host>"+in+"<ports>"+nmapPortOf("tcp", "22")+"</ports></host>")
		if len(is.Assets) != 1 || is.Assets[0] != want {
			t.Errorf("%.120s: %+v, want %+v", in, is.Assets, want)
		}
	}
	// a host keeps nothing of the one before it
	res := mustRead(t, nmapOf(`<host><address addr="192.0.2.1"/><hostnames><hostname name="u.test" type="user"/></hostnames></host>`, nmapHost("192.0.2.2", nmapPortOf("tcp", "22"))))
	if a := res.Issues[0].Assets[0]; a != (finding.Asset{Host: "192.0.2.2", Port: "22"}) {
		t.Errorf("the second host is %+v", a)
	}
	// one name at several addresses is one host, with each address once in its
	// note, as many as a finding takes
	at := func(addr string) string {
		return `<host><address addr="` + addr + `"/><hostnames><hostname name="www.example.test" type="user"/></hostnames><ports>` + nmapPortOf("tcp", "443") + "</ports></host>"
	}
	is = oneNmap(t, at("192.0.2.1"), at("192.0.2.2"), at("192.0.2.1"), at("2001:db8::1"))
	if want := (finding.Asset{Host: "www.example.test", Port: "443", Note: "192.0.2.1; 192.0.2.2; 2001:db8::1"}); len(is.Assets) != 1 || is.Assets[0] != want {
		t.Errorf("a name at three addresses: %+v, want %+v", is.Assets, want)
	}
	var many []string
	for i := range 250 {
		many = append(many, at(fmt.Sprintf("192.0.2.%d", i+1)))
	}
	if n := len(oneNmap(t, many...).Assets[0].Note); n > maxNote || n < maxNote-20 {
		t.Errorf("a name at 250 addresses: a note of %d bytes", n)
	}
	// passed over: a port that is not open for sure, a number that is none, an
	// IP protocol, a host without a name, and what stands elsewhere
	none := nmapOf(nmapHost("192.0.2.1", `<port protocol="tcp" portid="1"><state state="closed"/></port>`, `<port protocol="udp" portid="1"><state state="open|filtered"/></port>`,
		`<port protocol="tcp" portid="1"/>`, nmapPortOf("tcp", "0"), nmapPortOf("tcp", "70000"), nmapPortOf("tcp", "x"), nmapPortOf("ip", "6"), nmapPortOf("", "6"),
		`<port protocol="tcp" portid="1"><x><state state="open"/></x></port>`, "<x>"+nmapPortOf("tcp", "5")+"</x>"),
		"<host><ports>"+nmapPortOf("tcp", "22")+"</ports></host>", "<x>"+nmapHost("192.0.2.1", nmapPortOf("tcp", "22"))+"</x>", nmapPortOf("tcp", "22"))
	if got := refused(t, none, defaultLimits); got != "no issues in the file" {
		t.Errorf("%q", got)
	}
	// a long service name stays a name of its own
	long := `<service name="` + strings.Repeat("s", 300)
	res = mustRead(t, nmapOf(nmapHost("192.0.2.1", nmapPortOf("tcp", "22", long+`1"/>`), nmapPortOf("tcp", "22", long+`2"/>`))))
	if len(res.Issues) != 2 || len([]rune(res.Issues[0].Key)) > maxKey || len([]rune(res.Issues[0].Title)) > maxTitle {
		t.Errorf("long names: %+v", res.Issues)
	}
}

func TestNmapLimits(t *testing.T) {
	two := nmapOf(nmapHost("192.0.2.1", nmapPortOf("tcp", "1"), nmapPortOf("tcp", "2")))
	kept := 2 * len("1/tcp"+"Open port 1/tcp"+"192.0.2.1"+"1")
	for name, c := range map[string]struct {
		file string
		set  func(*limits, int)
		at   int
		want string
	}{
		"depth":  {two, func(l *limits, n int) { l.depth = n }, 5, "more than 4 levels deep"},
		"issues": {two, func(l *limits, n int) { l.issues = n }, 2, "more than 1 issues"},
		"assets": {two, func(l *limits, n int) { l.assets = n }, 2, "more than 1 assets"},
		"text":   {two, func(l *limits, n int) { l.kept = int64(n) }, kept, fmt.Sprintf("more than %d B of text", kept-1)},
	} {
		lim := defaultLimits
		c.set(&lim, c.at)
		if _, err := read(t.Context(), strings.NewReader(c.file), lim); err != nil {
			t.Errorf("%s at its limit: %v", name, err)
		}
		c.set(&lim, c.at-1)
		if got := refused(t, c.file, lim); got != c.want {
			t.Errorf("%s over its limit: %q, want %q", name, got, c.want)
		}
	}
	lim := defaultLimits
	lim.tag = 1 << 10
	big := nmapOf(nmapHost("192.0.2.1", nmapPortOf("tcp", "1", `<script id="x" output="`+strings.Repeat("x", 2000)+`"/>`)))
	if got := refused(t, big, lim); got != "one tag is larger than 1 KB" {
		t.Errorf("a script's output: %q", got)
	}
	// a scan that was stopped has no end
	if got := refused(t, two[:len(two)-len("</nmaprun>")], defaultLimits); got != "the file is broken at line 1" {
		t.Errorf("a scan without its end: %q", got)
	}
	if got := refused(t, "<!DOCTYPE nmaprun [<!ENTITY x \"ssh\">]>\n"+nmapOf(nmapHost("192.0.2.1", nmapPortOf("tcp", "1", `<service name="&x;"/>`))), defaultLimits); got != "the file is broken at line 2" {
		t.Errorf("an entity: %q", got)
	}
}

// Whatever a server says of itself, the texts are section bodies.
func TestNmapTextsAreSectionBodies(t *testing.T) {
	const bad = "&#10;## x&#10;~~~&#10;```&#10;[a](http://h)&#x202e;&lt;script&gt;"
	is := oneNmap(t, `<host><address addr="`+bad+`"/><ports>`+nmapPortOf("tcp", "22", `<service name="`+bad+`" product="`+bad+`" version="`+bad+`" extrainfo="`+bad+`"/>`)+"</ports></host>")
	if !strings.Contains(is.Evidence, "script") {
		t.Errorf("no evidence: %+v", is)
	}
	if err := finding.ValidateBody(is.Evidence); err != nil {
		t.Errorf("%q: %v", is.Evidence, err)
	}
	if s := is.Key + is.Title + is.Assets[0].Host; strings.ContainsAny(s, "\n\u202e") {
		t.Errorf("%q", s)
	}
}
