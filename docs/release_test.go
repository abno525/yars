package docs

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/db"
)

func readRoot(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The release workflow runs on a pushed version tag alone, reads with the
// least rights and writes only the draft release, checks the tag before it
// builds, builds the five targets without cgo with the tag as the version,
// and lists their sums. Every action is pinned by its commit.
func TestReleaseWorkflow(t *testing.T) {
	y := readRoot(t, "../.github/workflows/release.yml")
	var parsed struct {
		Jobs map[string]struct {
			Steps []map[string]any
		}
	}
	if err := yaml.Unmarshal([]byte(y), &parsed); err != nil || len(parsed.Jobs) != 2 || len(parsed.Jobs["build"].Steps) != 5 || len(parsed.Jobs["release"].Steps) != 2 {
		t.Fatalf("release.yml does not read as two jobs of 5 and 2 steps: %v", err)
	}
	on := y[strings.Index(y, "\non:\n"):strings.Index(y, "\npermissions:\n")]
	if !strings.Contains(on, "\n  push:\n    tags:\n      - 'v*'\n") {
		t.Errorf("the trigger is not a pushed v* tag:%s", on)
	}
	for _, bad := range []string{"pull_request", "branches", "workflow_dispatch", "schedule", "workflow_run"} {
		if strings.Contains(on, bad) {
			t.Errorf("the release runs on %s", bad)
		}
	}
	if !strings.Contains(y, "\npermissions:\n  contents: read\njobs:\n") {
		t.Error("the workflow's own rights are not contents: read")
	}
	rel := y[strings.Index(y, "\n  release:\n"):]
	if strings.Count(y, "contents: write") != 1 || !strings.Contains(rel, "    permissions:\n      contents: write\n") {
		t.Error("contents: write is not the release job's alone")
	}
	build := y[strings.Index(y, "\n  build:\n"):strings.Index(y, "\n  release:\n")]
	for _, want := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64",
		"CGO_ENABLED: '0'", "-trimpath", `-X main.version=$VERSION`, "SHA256SUMS", "persist-credentials: false",
		"go-version: stable\n", "check-latest: true\n", "cache: false\n"} {
		if !strings.Contains(build, want) {
			t.Errorf("the build job lacks %q", want)
		}
	}
	// the tag is checked before anything is fetched or built
	check := strings.Index(build, `v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?`)
	if check < 0 || check > strings.Index(build, "actions/checkout@") || check > strings.Index(build, "go build") {
		t.Error("the tag is not checked first")
	}
	if !strings.Contains(rel, "--draft") || !strings.Contains(rel, "--verify-tag") || strings.Contains(rel, "actions/checkout@") {
		t.Error("the release job does not make a draft of the tag, or checks out the code")
	}
	// a value of the event reaches a shell through the environment only
	for _, l := range strings.Split(y, "\n") {
		if strings.Contains(l, "${{") && !slices.Contains([]string{"VERSION: ${{ github.ref_name }}", "GH_TOKEN: ${{ github.token }}"}, strings.TrimSpace(l)) {
			t.Errorf("an expression outside the environment: %s", l)
		}
	}
	pin := regexp.MustCompile(`^\s+- uses: [a-z-]+/[a-z-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)
	n := 0
	for _, l := range strings.Split(y, "\n") {
		if strings.Contains(l, "uses:") {
			n++
			if !pin.MatchString(l) {
				t.Errorf("an action not pinned by its commit: %s", l)
			}
		}
	}
	if n == 0 {
		t.Error("no action")
	}
}

// The image builds without cgo with the version given, runs as an account
// that is not root with the data folder as its volume and the account's own,
// carries git and git http-backend but no pandoc, checks /healthz, and serves
// the volume.
func TestDockerfile(t *testing.T) {
	d := readRoot(t, "../Dockerfile")
	froms := regexp.MustCompile(`(?m)^FROM .*$`).FindAllString(d, -1)
	if len(froms) != 2 || !strings.HasSuffix(froms[0], " AS build") {
		t.Fatalf("not a build stage and a runtime: %v", froms)
	}
	run := d[strings.LastIndex(d, "\nFROM "):]
	for _, want := range []string{"CGO_ENABLED=0", "-trimpath", "-X main.version=${VERSION}"} {
		if !strings.Contains(d[:len(d)-len(run)], want) {
			t.Errorf("the build stage lacks %q", want)
		}
	}
	for _, want := range []string{"apk add --no-cache git git-daemon ca-certificates tini", "install -d -o yars -g yars -m 0700 /data",
		"\nUSER yars\n", "\nVOLUME /data\n", "\nHEALTHCHECK ", "http://127.0.0.1:8080/healthz", "\nEXPOSE 8080\n",
		"\nENTRYPOINT [\"/sbin/tini\", \"--\", \"yars\"]\n", "\nCMD [\"serve\", \"--data\", \"/data\", \"--addr\", \":8080\"]\n"} {
		if !strings.Contains(run, want) {
			t.Errorf("the runtime lacks %q", want)
		}
	}
	if strings.Contains(run, "USER root") || strings.Index(run, "/data\n") > strings.Index(run, "\nVOLUME /data\n") || strings.Contains(strings.ToLower(run), "apk add --no-cache pandoc") {
		t.Error("root, a volume made before its folder, or pandoc in the runtime")
	}
	// every file the build copies passes the ignore file
	allowed := dockerAllowed(t)
	for _, m := range regexp.MustCompile(`(?m)^COPY ([^-].*) \S+$`).FindAllStringSubmatch(d, -1) {
		for _, src := range strings.Fields(m[1]) {
			if !slices.Contains(allowed, strings.TrimSuffix(src, "/")) {
				t.Errorf("COPY %s is left out by .dockerignore", src)
			}
		}
	}
}

// dockerAllowed is what .dockerignore lets into the build: it starts by
// leaving out everything, so a private file at the repository's root never
// enters it.
func dockerAllowed(t *testing.T) []string {
	t.Helper()
	var lines []string
	for _, l := range strings.Split(readRoot(t, "../.dockerignore"), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 || lines[0] != "*" {
		t.Fatalf(".dockerignore does not start with *: %v", lines)
	}
	var allowed []string
	for _, l := range lines[1:] {
		if a, ok := strings.CutPrefix(l, "!"); ok {
			allowed = append(allowed, strings.TrimSuffix(a, "/"))
		}
	}
	for _, a := range allowed {
		if !slices.Contains([]string{"go.mod", "go.sum", "cmd", "internal", "docs", "LICENSE", "NOTICE"}, a) {
			t.Errorf(".dockerignore lets %q in", a)
		}
	}
	return allowed
}

// The changelog's top section is the release on its way, `(unreleased)`, or
// the newest one out, with its date; every section below it has its date.
// 1.0.0 opens with two sentences of what YARS is and has its upgrade notes
// before the changes. The newest schema the changelog names is the one this
// build writes. A new release's section goes above 1.0.0's and passes too.
func TestChangelogForRelease(t *testing.T) {
	c := readRoot(t, "../CHANGELOG.md")
	if bad := changelogProblems(c, db.SchemaVersion); len(bad) > 0 {
		t.Errorf("CHANGELOG.md:\n%s", strings.Join(bad, "\n"))
	}
	// the cases below put their own section on its way on top: the file's goes
	if h := regexp.MustCompile(`(?m)^## .*$`).FindAllStringIndex(c, 2); len(h) == 2 && strings.HasSuffix(c[h[0][0]:h[0][1]], " (unreleased)") {
		c = c[:h[0][0]] + c[h[1][0]:]
	}
	top := strings.Index(c, "\n## ")
	if top < 0 {
		t.Fatal("no release section")
	}
	// what is left may name an older schema than this build writes: the cases
	// are held against the one it names
	rest := newestSchema(c)
	above := func(s string) string { return c[:top] + s + c[top:] }
	next := above("\n## 1.1.0 (unreleased)\n\n### Fixed\n\n- A fix.\n")
	if bad := changelogProblems(next, rest); len(bad) > 0 {
		t.Errorf("a next release on top:\n%s", strings.Join(bad, "\n"))
	}
	newer := above("\n## 1.1.0 (unreleased)\n\n### Upgrade notes\n\n- The database schema is 1000.\n")
	if bad := changelogProblems(newer, 1000); len(bad) > 0 {
		t.Errorf("a next release with a new schema:\n%s", strings.Join(bad, "\n"))
	}
	for name, s := range map[string]string{
		"a schema the build does not write": newer,
		"two releases on their way":         above("\n## 1.2.0 (unreleased)\n\n- A.\n\n## 1.1.0 (unreleased)\n\n- B.\n"),
		"no version":                        above("\n## Unreleased\n\n- A.\n"),
	} {
		if len(changelogProblems(s, rest)) == 0 {
			t.Errorf("%s passes", name)
		}
	}
}

// newestSchema is the schema number c names first, so the newest; 0 for
// none.
func newestSchema(c string) int {
	m := regexp.MustCompile(`The database schema is (\d+)\.`).FindStringSubmatch(c)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// changelogProblems lists what keeps c from being the changelog of a build
// that writes the given schema.
func changelogProblems(c string, schema int) []string {
	var bad []string
	heads := regexp.MustCompile(`(?m)^## .*$`).FindAllString(c, -1)
	version := regexp.MustCompile(`^## \d+\.\d+\.\d+ \((unreleased|\d{4}-\d{2}-\d{2})\)$`)
	dated := regexp.MustCompile(`^## \d+\.\d+\.\d+ \(\d{4}-\d{2}-\d{2}\)$`)
	for i, h := range heads {
		if i == 0 && !version.MatchString(h) || i > 0 && !dated.MatchString(h) {
			bad = append(bad, "a heading that is not a version with its date or (unreleased) on top: "+h)
		}
	}
	i := strings.Index(c, "\n## 1.0.0 (")
	if i < 0 {
		return append(bad, "no 1.0.0 section")
	}
	one := c[i:]
	if next := strings.Index(one[1:], "\n## "); next > 0 {
		one = one[:next+1]
	}
	if !regexp.MustCompile(`^\n## 1\.0\.0 \(\d{4}-\d{2}-\d{2}\)\n\nYARS keeps each pentest finding as one Markdown file in git\.`).MatchString(one) {
		bad = append(bad, "1.0.0 is not dated or does not open with what YARS is")
	}
	notes, added := strings.Index(one, "\n### Upgrade notes\n"), strings.Index(one, "\n### Added\n")
	if notes < 0 || added < 0 || notes > added {
		bad = append(bad, "1.0.0 has no Upgrade notes before Added")
	}
	if newestSchema(c) != schema {
		bad = append(bad, "the newest schema named is not "+strconv.Itoa(schema))
	}
	return bad
}

// The README says the three ways to get yars, the deploy guide has the
// details, and the pages that need a local yars say where to get one.
func TestInstallDocs(t *testing.T) {
	const releases = "https://github.com/abno525/yars/releases"
	r := readRoot(t, "../README.md")
	i := strings.Index(r, "\n## Install\n")
	if i < 0 || i > strings.Index(r, "\n## Start\n") {
		t.Fatal("the README has no Install section before Start")
	}
	inst := r[i:strings.Index(r, "\n## Start\n")]
	// docker logs: /setup asks for the setup code, which only the log has
	for _, want := range []string{releases, "docker run", "--stop-timeout 75", "docker logs yars", "go install github.com/abno525/yars/cmd/yars@latest", "Needs Go 1.27.2 or later.", "(docs/deploy.md#install)"} {
		if !strings.Contains(inst, want) {
			t.Errorf("the README's Install lacks %q", want)
		}
	}
	d := readRoot(t, "deploy.md")
	for _, want := range []string{releases, "sha256sum -c SHA256SUMS --ignore-missing", "yars-v1.0.0-linux-amd64",
		"\n## Docker\n", "docker build --build-arg VERSION=v1.0.0 -t yars:v1.0.0 .", "yars:v1.0.0 init /data",
		"--stop-timeout 75", "docker logs yars", "no pandoc and no xelatex", "uid 10001", "dubious ownership"} {
		if !strings.Contains(d, want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
	for _, page := range []string{"git.md", "mcp.md"} {
		if !strings.Contains(readRoot(t, page), "](deploy.md#install)") {
			t.Errorf("%s does not say where to get yars", page)
		}
	}
}
