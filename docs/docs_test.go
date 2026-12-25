package docs

import (
	"bytes"
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
	"github.com/abno525/yars/internal/wstg"
)

// The binary carries the pages of Pages and no other file of docs/: a
// planning note or an operator's page beside them is not compiled in.
func TestOnlyTheNamedPagesAreEmbedded(t *testing.T) {
	ents, err := fs.ReadDir(FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		if e.IsDir() {
			t.Errorf("a folder is embedded: %s", e.Name())
		}
		got = append(got, e.Name())
	}
	var want []string
	for _, p := range Pages {
		want = append(want, p+".md")
		if s, err := Page(p); err != nil || s == "" {
			t.Errorf("Page(%q): %v", p, err)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("embedded %v, want %v", got, want)
	}
	for _, p := range []string{"open-decisions-2026-11-07", "deploy", "known-limits"} {
		if _, err := Page(p); err == nil {
			t.Errorf("%s.md is embedded", p)
		}
	}
}

// The templates guide has a row for every placeholder.
func TestTemplatesGuideNamesEveryPlaceholder(t *testing.T) {
	g, err := Page("templates")
	if err != nil {
		t.Fatal(err)
	}
	if len(finding.Placeholders) == 0 {
		t.Fatal("no placeholders")
	}
	for _, name := range finding.Placeholders {
		if want := "\n| `{{" + name + "}}` | "; !strings.Contains(g, want) {
			t.Errorf("the guide lacks %q", want)
		}
	}
}

// The commands of the deploy guide are pasted as they are: they make the data
// folders private and harden the unit without cutting off what the service
// writes.
func TestDeployGuideHardening(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	g := string(b)
	for _, want := range []string{
		"install -d -o yars -g yars -m 0700 /srv/yars\n", "install -d -o yars -g yars -m 0700 /srv/yars-restored\n",
		"NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/srv/yars /var/lib/yars", "PrivateTmp=yes",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
}

// The crontab's clean-up finds old backups, encrypted ones too.
func TestDeployGuideCleanUpFindsBackups(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(b), "find /backups -name '")
	pattern, _, _ := strings.Cut(rest, "'")
	for _, name := range []string{"yars-2026-11-11.zip", "yars-2026-11-11.zip.age"} {
		if ok, err := path.Match(pattern, name); !ok || err != nil {
			t.Errorf("the clean-up of old backups (%q) leaves %s: %v", pattern, name, err)
		}
	}
}

// Uninstalling copies the final backup out of the backup folder with a
// command, and the command that removes the data does not remove the
// backups with it: pasted in order, the blocks leave a copy. /etc/yars is
// optional, so its removal does not fail where it was never made.
func TestDeployGuideUninstallKeepsTheBackup(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	g := string(b)
	i := strings.Index(g, "\n## Uninstall\n")
	if i < 0 {
		t.Fatal("no Uninstall section")
	}
	sec := g[i:]
	out := strings.Index(sec, "--out /backups/yars-final.zip\n")
	cp := strings.Index(sec, "sudo install -m 0600 /backups/yars-final.zip /root/yars-final.zip\n")
	rm := strings.Index(sec, "sudo rm -r /srv/yars\n")
	last := strings.Index(sec, "sudo rm -r /backups\n")
	if out < 0 || cp < out || rm < cp || last < rm {
		t.Fatalf("the order is not backup (%d), copy (%d), remove the data (%d), remove the backups (%d)", out, cp, rm, last)
	}
	// the backups go in a block of their own, after a sentence in between
	if !strings.Contains(sec[rm:last], "```\n\n") || !strings.Contains(sec[rm:last], "another machine") {
		t.Error("the backup folder is removed in the same block as the data")
	}
	if !strings.Contains(sec, "sudo rm -rf /etc/yars\n") {
		t.Error("removing /etc/yars fails where it was never made")
	}
	for _, l := range strings.Split(sec, "\n") {
		if strings.Contains(l, " rm ") && strings.Contains(l, "/backups") && l != "sudo rm -r /backups" {
			t.Errorf("a removal names the backup folder among others: %s", l)
		}
	}
}

// logLine is one line of the service log as its handler writes it (text
// form), at a fixed time.
func logLine(t *testing.T, level slog.Level, msg string, args ...any) string {
	t.Helper()
	var buf bytes.Buffer
	r := slog.NewRecord(time.Date(2026, 11, 26, 14, 0, 3, 0, time.UTC), level, msg, 0)
	r.Add(args...)
	if err := logs.Handler(&buf, logs.Text, slog.LevelDebug).Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// The example lines of the Logs section are what the handler writes.
func TestDeployGuideLogLines(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		logLine(t, slog.LevelInfo, "request", "req", "4f2a9c1b", "method", "GET", "route", "GET /e/{eng}/f/{fid}", "status", 200, "ms", 12, "user", "alice", "eng", "acme", "finding", "F-002"),
		logLine(t, slog.LevelWarn, "login failed", "user", "alice", "remote", "127.0.0.1:53412", "forwarded_for", "203.0.113.9", "req", "7c1e0b3a"),
		logLine(t, slog.LevelWarn, "git login failed", "user", "alice", "remote", "127.0.0.1:53418", "forwarded_for", "203.0.113.9", "req", "0d5f9a21"),
		logLine(t, slog.LevelWarn, "login locked", "user", "alice", "until", "2026-11-26T14:15:00Z"),
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
}

// The fail2ban patterns of the deploy guide take the address from the right
// place. A failed login's name comes first on its line and is the client's
// own text: a name that holds " remote=<another address>" must not choose
// the address that is banned. The patterns are run over lines the handler
// writes.
func TestDeployGuideFail2banPattern(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	var pats []*regexp.Regexp
	for _, l := range strings.Split(string(b), "\n") {
		src, ok := strings.CutPrefix(l, "failregex = ")
		if !ok {
			continue
		}
		// fail2ban's own parts: the journal's prefix, and the address it bans
		if !strings.HasPrefix(src, "^%(__prefix_line)s") || strings.Count(src, "<HOST>") != 1 {
			t.Fatalf("a failregex without the prefix or with no single <HOST>: %s", src)
		}
		src = strings.Replace(src, "%(__prefix_line)s", "", 1)
		src = strings.Replace(src, "<HOST>", `\[?(?P<host>[0-9a-fA-F:.]+?)\]?`, 1)
		re, err := regexp.Compile(src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		pats = append(pats, re)
	}
	if len(pats) != 2 {
		t.Fatalf("%d failregex lines in the deploy guide, want the direct one and the one behind a proxy", len(pats))
	}
	direct, proxied := pats[0], pats[1]
	host := func(re *regexp.Regexp, line string) string {
		m := re.FindStringSubmatch(line)
		if m == nil {
			return ""
		}
		return m[re.SubexpIndex("host")]
	}
	const real, other = "203.0.113.9", "198.51.100.7"
	names := []string{"alice", "x remote=" + other + ":1", "x remote=" + other + ":1 y", `x" remote=` + other + `:1 y`, `x\" remote=` + other + `:1 y`,
		`a" level=WARN msg="login failed" user=b remote=` + other + ":1 ", "x\nremote=" + other + ":1 ", "remote=" + other + ":1", "",
		"x forwarded_for=" + other + " y", `x" remote=127.0.0.1:1 forwarded_for=` + other + " "}
	for _, name := range names {
		for _, msg := range []string{"login failed", "git login failed"} {
			line := logLine(t, slog.LevelWarn, msg, "user", name, "remote", real+":4711", "req", "4f2a9c1b")
			if got := host(direct, line); got != real {
				t.Errorf("direct: name %q bans %q, want %q\n%s", name, got, real, line)
			}
			// behind a proxy that sets the header to the client's address
			line = logLine(t, slog.LevelWarn, msg, "user", name, "remote", "127.0.0.1:53412", "forwarded_for", real, "req", "4f2a9c1b")
			if got := host(proxied, line); got != real {
				t.Errorf("behind a proxy: name %q bans %q, want %q\n%s", name, got, real, line)
			}
			if got := host(direct, line); got != "127.0.0.1" {
				t.Errorf("direct, behind a proxy: name %q gives %q, want the proxy's own address\n%s", name, got, line)
			}
		}
	}
	// an IPv6 address
	if got := host(direct, logLine(t, slog.LevelWarn, "login failed", "user", "alice", "remote", "[2001:db8::1]:4711")); got != "2001:db8::1" {
		t.Errorf("IPv6: %q", got)
	}
	// a header a client sent and the proxy appended to is a list: not matched
	if got := host(proxied, logLine(t, slog.LevelWarn, "login failed", "user", "alice", "remote", "127.0.0.1:1", "forwarded_for", other+", "+real)); got != "" {
		t.Errorf("a forwarded list bans %q", got)
	}
	// other lines ban nobody
	for _, line := range []string{
		logLine(t, slog.LevelWarn, "login locked", "user", "alice", "until", "2026-11-26T14:15:00Z"),
		logLine(t, slog.LevelInfo, "request", "req", "4f2a9c1b", "method", "POST", "route", "POST /login", "status", 401, "ms", 80),
		logLine(t, slog.LevelInfo, "login failed", "user", "alice", "remote", real+":1"),
		logLine(t, slog.LevelWarn, "request failed", "err", `msg="login failed" user=alice remote=`+other+":1 "),
	} {
		if host(direct, line) != "" || host(proxied, line) != "" {
			t.Errorf("a line that is no failed login bans an address: %s", line)
		}
	}
}

// The git release the deploy guide asks for is the one the start checks
// (gitrepo.MinVersion): the page and the check cannot drift apart. The
// guide says the start checks it, and the changelog names the refusal.
func TestDeployGuideGitVersionIsTheCheckedOne(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	need := "git " + gitrepo.MinVersion() + " or later"
	d := read("deploy.md")
	for _, want := range []string{"**" + need + "**", "`yars serve` and `yars init` check the version first and do not start with an older git, or without git",
		"`git: the version does not read; the start goes on (YARS needs " + need + ")`"} {
		if !strings.Contains(d, want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
	if cl := read("../CHANGELOG.md"); !strings.Contains(cl, "`"+need+" is needed; this is git 2.25`") || !strings.Contains(cl, "`git is not on the PATH`") {
		t.Error("CHANGELOG does not name the refusal of an old git and of no git")
	}
}

// ciJob returns one job of the CI workflow: from its name to the next job's.
func ciJob(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	y := string(b)
	i := strings.Index(y, "\n  "+name+":\n")
	if i < 0 {
		t.Fatalf("ci.yml has no job %s", name)
	}
	job := y[i+1:]
	for _, l := range strings.SplitAfter(job, "\n")[1:] {
		// the next job's name, or the comment above it, at the jobs' indent
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") {
			return job[:strings.Index(job, "\n"+l)+1]
		}
	}
	return job
}

// The vulnerability job builds with the newest Go release, not with go.mod's
// minimum: an advisory against the standard library of the minimum, fixed in
// a later patch release, does not turn master red. The deploy guide tells
// the operator to build with that release too.
func TestCIVulnJobUsesTheNewestGo(t *testing.T) {
	j := ciJob(t, "vuln")
	if !strings.Contains(j, "govulncheck@v") {
		t.Fatalf("the vuln job: %s", j)
	}
	if strings.Contains(j, "go-version-file") || !strings.Contains(j, "go-version: stable\n") || !strings.Contains(j, "check-latest: true\n") {
		t.Errorf("the vuln job does not set up the newest Go release:\n%s", j)
	}
	// the other jobs keep go.mod's release
	for _, n := range []string{"test", "race"} {
		if !strings.Contains(ciJob(t, n), "go-version-file: go.mod\n") {
			t.Errorf("the %s job does not use go.mod's Go release", n)
		}
	}
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "Build with the newest patch release") {
		t.Error("the deploy guide does not ask for the newest patch release")
	}
}

// The race job gives one package more than go test's ten minutes (the web
// package alone may need them under the detector), and the job more than
// its packages one after the other.
func TestCIRaceJobSetsItsTimeouts(t *testing.T) {
	j := ciJob(t, "race")
	if !strings.Contains(j, "run: go test -race -p 1 -timeout 45m ./internal/...\n") {
		t.Errorf("the race step has no timeout of its own:\n%s", j)
	}
	if !strings.Contains(j, "timeout-minutes: 120\n") {
		t.Errorf("the race job's own limit:\n%s", j)
	}
}

// The reports job makes real reports: it installs what the tests need, and
// fails where one is missing instead of skipping the test. It is not on pull
// requests, and CONTRIBUTING has its command and says what it needs.
func TestCIReportsJob(t *testing.T) {
	const run = "YARS_REPORT_TOOLS=1 go test ./internal/export/"
	j := ciJob(t, "reports")
	for _, want := range []string{"run: " + run + "\n", " pandoc ", " poppler-utils ", " texlive-xetex ", "go-version-file: go.mod\n",
		"if: github.event_name == 'push' || github.event_name == 'workflow_dispatch'\n"} {
		if !strings.Contains(j, want) {
			t.Errorf("the reports job lacks %q:\n%s", want, j)
		}
	}
	b, err := os.ReadFile("../CONTRIBUTING.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\n" + run + "\n", "`pandoc`, `xelatex` and `pdftotext`"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("CONTRIBUTING lacks %q", want)
		}
	}
}

// go.mod names the module by the repository's address, and the README and
// the deploy guide install the command from that path: the documented
// `go install` works only while the two agree.
func TestInstallPathIsGoModsModule(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	first, _, _ := strings.Cut(read("../go.mod"), "\n")
	if first != "module github.com/abno525/yars" {
		t.Fatalf("go.mod's first line: %q", first)
	}
	install := "go install " + strings.TrimPrefix(first, "module ") + "/cmd/yars@latest\n"
	if !strings.Contains(read("../README.md"), install) {
		t.Errorf("README lacks %q", install)
	}
	d := read("deploy.md")
	if !strings.Contains(d, strings.TrimSuffix(install, "\n")) {
		t.Errorf("the deploy guide lacks %q", install)
	}
	_, rest, _ := strings.Cut(read("../go.mod"), "\ngo ")
	release, _, _ := strings.Cut(rest, "\n")
	if want := "Needs Go " + release + " or later."; release == "" || !strings.Contains(read("../README.md"), want) {
		t.Errorf("README lacks %q", want)
	}
}

// NOTICE names every module of go.mod at go.mod's version, and no other:
// a dependency update that leaves NOTICE behind fails here.
func TestNoticeListsGoModsModules(t *testing.T) {
	read := func(name string) []string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(string(b), "\n")
	}
	var mods []string
	in := false
	for _, l := range read("../go.mod") {
		f := strings.Fields(l)
		switch {
		case len(f) == 2 && f[0] == "require" && f[1] == "(":
			in = true
		case len(f) == 1 && f[0] == ")":
			in = false
		case len(f) >= 3 && f[0] == "require":
			mods = append(mods, f[1]+" "+f[2])
		case in && len(f) >= 2:
			mods = append(mods, f[0]+" "+f[1])
		}
	}
	if len(mods) == 0 {
		t.Fatal("no module read from go.mod")
	}
	var listed []string
	for _, l := range read("../NOTICE") {
		// a module line: "<host.tld/path> v<version>", at the start of the line
		f := strings.Fields(l)
		if len(f) == 2 && !strings.HasPrefix(l, " ") && strings.Contains(f[0], ".") && strings.Contains(f[0], "/") && strings.HasPrefix(f[1], "v") {
			listed = append(listed, l)
		}
	}
	for _, m := range mods {
		if !slices.Contains(listed, m) {
			t.Errorf("NOTICE lacks %q of go.mod", m)
		}
	}
	for _, l := range listed {
		if !slices.Contains(mods, l) {
			t.Errorf("NOTICE names %q, which go.mod does not", l)
		}
	}
}

// NOTICE names the version of the CWE list that is built in: a list made anew
// that leaves NOTICE behind fails here.
func TestNoticeNamesTheCWEList(t *testing.T) {
	list, err := os.ReadFile("../internal/refs/cwe.csv")
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(list), "\n")
	version, ok := strings.CutPrefix(first, "# ")
	if !ok || !strings.HasPrefix(version, "CWE ") {
		t.Fatalf("the list begins with %q", first)
	}
	notice, err := os.ReadFile("../NOTICE")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(notice), "\n"+version+" (internal/refs/cwe.csv)\n") {
		t.Errorf("NOTICE does not name %q", version)
	}
}

// NOTICE credits the list of the Web Security Testing Guide as its licence
// asks: the guide with its version, the authors, the address, the licence and
// what was changed. The licence's text is where it says.
func TestNoticeNamesTheWSTGList(t *testing.T) {
	b, err := os.ReadFile("../NOTICE")
	if err != nil {
		t.Fatal(err)
	}
	_, entry, ok := strings.Cut(string(b), "\nOWASP Web Security Testing Guide "+wstg.Version+" (internal/wstg/list.yaml)\n")
	if !ok {
		t.Fatal("NOTICE does not name the list with its version")
	}
	entry, _, _ = strings.Cut(entry, "\n\n")
	for _, want := range []string{
		"The OWASP Foundation and the guide's contributors", "https://github.com/OWASP/wstg/tree/v" + wstg.Version, "Changed:", "WSTG-INPV-13",
		"Creative Commons Attribution-ShareAlike 4.0 International", "https://creativecommons.org/licenses/by-sa/4.0/", "Text: internal/wstg/LICENSE.txt",
	} {
		if !strings.Contains(entry, want) {
			t.Errorf("NOTICE lacks %q", want)
		}
	}
	text, err := os.ReadFile("../internal/wstg/LICENSE.txt")
	if err != nil || !strings.HasPrefix(string(text), "Attribution-ShareAlike 4.0 International") {
		t.Errorf("the licence's text: %.60q %v", text, err)
	}
}

// CONTRIBUTING lists every command CI's test job runs on a pull request,
// staticcheck at CI's pinned version among them: what passes there passes
// in CI.
func TestContributingListsCIsCommands(t *testing.T) {
	b, err := os.ReadFile("../CONTRIBUTING.md")
	if err != nil {
		t.Fatal(err)
	}
	c := string(b)
	n := 0
	for _, l := range strings.Split(ciJob(t, "test"), "\n") {
		cmd, ok := strings.CutPrefix(strings.TrimSpace(l), "run: ")
		if !ok || cmd == "|" {
			continue
		}
		n++
		if !strings.Contains(c, "\n"+cmd+"\n") {
			t.Errorf("CONTRIBUTING lacks CI's command %q", cmd)
		}
	}
	if n < 5 || !strings.Contains(c, "staticcheck@v") {
		t.Errorf("%d commands read from the test job; staticcheck must be one", n)
	}
}

// The git guide names what a push says about evidence as the code writes it.
func TestGitGuideEvidence(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	pointer := string(store.Pointer{SHA256: "1a2b" + strings.Repeat("0", 60), Size: 5}.Bytes())
	start := pointer[:strings.Index(pointer, "1a2b")]
	for what, data := range map[string]string{
		"a program": "\x7fELF\x02\x01\x01\x00", "the file itself": "%PDF-1.7\n",
		"a pointer to nothing": pointer, "a pointer cut off": start,
	} {
		err := store.CheckAttachment("x", []byte(data), false, nil)
		if err == nil {
			t.Errorf("%s is accepted", what)
			continue
		}
		words := strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": ")
		if !strings.Contains(g, "| `…/attachments/x: "+words+"` |") {
			t.Errorf("%s: the guide has no row for %q", what, words)
		}
	}
}

// The git guide's table of a brand's file has the keys the file takes, and
// its example is a brand.
func TestBrandDocs(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, ok := strings.Cut(g, "\n### Brands\n")
	if !ok {
		t.Fatal("no Brands section")
	}
	if i := strings.Index(sec, "\n## "); i >= 0 {
		sec = sec[:i]
	}
	var want []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[export.Brand]()) {
		if key, _, _ := strings.Cut(f.Tag.Get("yaml"), ","); key != "-" {
			want = append(want, key)
		}
	}
	_, table, _ := strings.Cut(sec, "| Key | Value |\n|---|---|\n")
	table, _, _ = strings.Cut(table, "\n\n")
	var got []string
	for _, m := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\|").FindAllStringSubmatch(table, -1) {
		got = append(got, m[1])
	}
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("the table's keys are %q, the file's %q", got, want)
	}
	_, example, _ := strings.Cut(sec, "```yaml\n")
	example, _, _ = strings.Cut(example, "```")
	if b, err := export.ParseBrand("acme.yaml", []byte(example)); err != nil || b.Classification == "" {
		t.Errorf("the example: %+v, %v\n%s", b, err, example)
	}
}

// The git guide lists every fixed word of a report, in the report's order. The
// metrics of CVSS and their values are there by their pattern, with an example.
func TestLanguageDocs(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, ok := strings.Cut(g, "\n### Languages\n")
	if !ok {
		t.Fatal("no Languages section")
	}
	if i := strings.Index(sec, "\n### "); i >= 0 {
		sec = sec[:i]
	}
	metric := regexp.MustCompile(`^cvss\.[a-z]{1,2}(\.[a-z])?$`)
	english := map[string]string{}
	var want []string
	for _, k := range export.Keys() {
		english[string(k.Key)] = k.English
		if !metric.MatchString(string(k.Key)) {
			want = append(want, string(k.Key)+" "+k.English)
		}
	}
	if len(want) == len(english) {
		t.Fatal("no key of a CVSS metric")
	}
	_, table, _ := strings.Cut(sec, "| Key | English |\n|---|---|\n")
	table, _, _ = strings.Cut(table, "\n\n")
	var got []string
	for _, line := range strings.Split(table, "\n") {
		if strings.Contains(line, "<metric>") {
			continue
		}
		m := regexp.MustCompile("^\\| `([^`]+)` \\| (.+) \\|$").FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("a row that is none: %q", line)
		}
		got = append(got, m[1]+" "+m[2])
	}
	if !slices.Equal(got, want) {
		t.Errorf("the guide's words are %q, the report's %q", got, want)
	}
	for _, c := range []struct{ pattern, example string }{{"`cvss.<metric>`", "cvss.av"}, {"`cvss.<metric>.<value>`", "cvss.av.n"}} {
		if row := "| " + c.pattern + " | `" + c.example + "`: " + english[c.example] + " |"; english[c.example] == "" || !strings.Contains(table, row) {
			t.Errorf("the table lacks %q", row)
		}
	}
	_, example, _ := strings.Cut(sec, "```yaml\n")
	example, _, _ = strings.Cut(example, "```")
	if l, err := export.ParseLanguage("de.yaml", []byte(example)); err != nil || len(l) == 0 {
		t.Errorf("the example: %v\n%s", err, example)
	}
}

// The pages for a rule script and a webhook name every result of a retest.
func TestDocsNameEveryRetestResult(t *testing.T) {
	for page, row := range map[string]string{"rules": "\n| `retest_result` |", "webhooks": "\n| `finding.retest_result` |"} {
		x, err := Page(page)
		if err != nil {
			t.Fatal(err)
		}
		_, line, _ := strings.Cut(x, row)
		line, _, _ = strings.Cut(line, "\n")
		for _, r := range workflow.RetestResults {
			if !strings.Contains(line, "`"+r+"`") {
				t.Errorf("%s.md does not name %s: %q", page, r, line)
			}
		}
	}
}
