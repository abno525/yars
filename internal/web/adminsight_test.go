package web

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/notify"
	"github.com/abno525/yars/internal/store"
)

// setAdminSight switches Admins see every engagement as the page's form does.
func setAdminSight(t *testing.T, e *env, v string) {
	t.Helper()
	if rec := e.do(t, "dora", "POST", "/admin/users/admin-sight", url.Values{"admin_sight": {v}}, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/users" {
		t.Fatalf("admin_sight=%s: %d %s", v, rec.Code, rec.Header().Get("Location"))
	}
}

// sightEnv is a server with a second engagement, "secret-client", that holds
// one finding, and ann, an admin who is no director and on the team of acme.
func sightEnv(t *testing.T, e *env) (*env, store.FindingRef) {
	t.Helper()
	newEng(t, e, "secret-client")
	ref, err := e.srv.Store.CreateFinding("secret-client", "Zqsecret hole", doraGit)
	if err != nil {
		t.Fatal(err)
	}
	e.addUser(t, config.User{Username: "ann", Role: "pentester", IsAdmin: true})
	if err := e.srv.Store.DB().AddMembers("acme", "ann"); err != nil {
		t.Fatal(err)
	}
	return e, ref
}

func TestAdminSightSwitch(t *testing.T) {
	e := setup(t)
	on := regexp.MustCompile(`name="admin_sight" value="(\w+)" checked><span>(\w+)</span>`)
	shows := func(value, label string) {
		t.Helper()
		b := e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String()
		if m := on.FindAllStringSubmatch(b, -1); len(m) != 1 || m[0][1] != value || m[0][2] != label {
			t.Fatalf("the page shows %q, want %s", m, label)
		}
		wantAll(t, "the switch", b, ">Admins see every engagement</span>")
		if i, j, k := strings.Index(b, `id="two-factor"`), strings.Index(b, `id="admin-sight"`), strings.Index(b, "<h2>Users</h2>"); i < 0 || j < i || k < j {
			t.Fatalf("Login at %d, Access at %d, Users at %d", i, j, k)
		}
	}
	shows("on", "On") // a data folder without the setting
	setAdminSight(t, e, "off")
	shows("off", "Off")
	setAdminSight(t, e, "off")
	for _, bad := range []string{"", "0", "Off"} {
		if rec := e.do(t, "dora", "POST", "/admin/users/admin-sight", url.Values{"admin_sight": {bad}}, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("admin_sight=%q: %d", bad, rec.Code)
		}
	}
	e.addUser(t, config.User{Username: "dirk", Role: "director"})
	if rec := e.do(t, "dirk", "POST", "/admin/users/admin-sight", url.Values{"admin_sight": {"on"}}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("a director who is no admin: %d", rec.Code)
	}
	shows("off", "Off")
	setAdminSight(t, e, "on")
	shows("on", "On")
	l, err := e.srv.Store.DB().AuditLog(50)
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, a := range l {
		if a.Action == "setting.admin_sight" {
			rows = append(rows, a.Actor+" "+a.Detail)
		}
	}
	if !slices.Equal(rows, []string{"dora on", "dora off"}) {
		t.Errorf("audit rows %q", rows)
	}

	// the simple workflow: everyone sees every engagement
	s := setupSimple(t)
	if b := s.do(t, "anna", "GET", "/admin/users", nil, nil).Body.String(); strings.Contains(b, "admin_sight") || !strings.Contains(b, "<h2>Users</h2>") {
		t.Errorf("the simple workflow's Users page:\n%s", b)
	}
	if rec := s.do(t, "anna", "POST", "/admin/users/admin-sight", url.Values{"admin_sight": {"off"}}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("the simple workflow: %d", rec.Code)
	}
}

// Switched off, no page tells an admin who is no director of an engagement
// whose team they are not on, whatever was read before; a director's pages
// stay as they are.
func TestAdminSightOffPages(t *testing.T) {
	e, ref := sightEnv(t, setup(t))
	const board = "/e/secret-client"
	fnd := board + "/f/" + ref.Dir
	direct := []string{board, fnd, fnd + "/chat", fnd + "/workflow", board + "/settings", board + "/export", "/events?eng=secret-client"}
	lists := []string{"/", "/engagements", "/engagements?show=active", "/inbox", "/notifications", "/search?q=Zqsecret", "/admin/users", "/admin/structure"}
	tells := func(b string) bool {
		return strings.Contains(b, "secret-client") || strings.Contains(b, "Zqsecret hole")
	}
	if b := e.do(t, "ann", "GET", "/engagements", nil, nil).Body.String(); !tells(b) || !strings.Contains(b, "?show=deleted") {
		t.Fatal("with On the list does not name it: this test shows nothing")
	}
	e.do(t, "ann", "GET", "/inbox", nil, nil)
	setAdminSight(t, e, "off")
	for _, p := range direct {
		if rec := e.do(t, "ann", "GET", p, nil, nil); rec.Code != http.StatusNotFound || tells(rec.Body.String()) {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
		if p != "/events?eng=secret-client" { // (a stream never ends)
			if rec := e.do(t, "dora", "GET", p, nil, nil); rec.Code != http.StatusOK {
				t.Errorf("GET %s by a director: %d", p, rec.Code)
			}
		}
	}
	for _, p := range lists {
		if rec := e.do(t, "ann", "GET", p, nil, nil); rec.Code != http.StatusOK || tells(rec.Body.String()) {
			t.Errorf("GET %s: %d, or it names the other engagement", p, rec.Code)
		}
	}
	// the records of deleted engagements have no team to ask
	if b := e.do(t, "ann", "GET", "/engagements?show=deleted", nil, nil).Body.String(); strings.Contains(b, "show=deleted") {
		t.Error("the list has the filter Deleted")
	}
	if b := e.do(t, "dora", "GET", "/engagements?show=deleted", nil, nil).Body.String(); !strings.Contains(b, "show=deleted") {
		t.Error("a director's list lacks the filter Deleted")
	}
	if rec := e.do(t, "ann", "GET", "/e/acme", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("their own: %d", rec.Code)
	}
	setAdminSight(t, e, "on")
	if rec := e.do(t, "ann", "GET", board, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("switched on again: %d", rec.Code)
	}
}

// An admin who sees their own engagements still makes one, is on its team and
// changes that team afterwards, and no other's.
func TestAdminSightOffCreates(t *testing.T) {
	e, _ := sightEnv(t, setup(t))
	setAdminSight(t, e, "off")
	if b := e.do(t, "ann", "GET", "/engagements", nil, nil).Body.String(); !strings.Contains(b, `href="/engagements/new"`) {
		t.Error("no New engagement")
	}
	if rec := e.do(t, "ann", "POST", "/engagements/new", url.Values{"id": {"mine"}, "name": {"Mine"}}, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/mine" {
		t.Fatalf("create: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.do(t, "ann", "GET", "/e/mine", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("the new engagement: %d", rec.Code)
	}
	add := func(eng string) int {
		t.Helper()
		return e.do(t, "ann", "POST", "/e/"+eng+"/settings/team", url.Values{"user": {"alice"}}, nil).Code
	}
	if code := add("mine"); code != http.StatusSeeOther {
		t.Errorf("add a member: %d", code)
	}
	if m, err := e.srv.Store.Members("mine"); err != nil || !slices.Contains(m, "alice") || !slices.Contains(m, "ann") {
		t.Errorf("the team: %q %v", m, err)
	}
	if code := add("secret-client"); code != http.StatusNotFound {
		t.Errorf("add a member to another's: %d", code)
	}
	if m, err := e.srv.Store.Members("secret-client"); err != nil || slices.Contains(m, "alice") {
		t.Errorf("the other's team: %q %v", m, err)
	}
}

// The rule bench reads findings: it runs on the admin's engagements only.
func TestAdminBenchOtherEngagement(t *testing.T) {
	e := setupSerial(t)
	e.rules(t, "- id: hole\n  target: title\n  regex_forbid: hole\n  level: warning\n  message: no holes\n", nil)
	e, ref := sightEnv(t, e)
	form := func(eng, fid string, more ...string) url.Values {
		v := url.Values{"rule": {"hole"}, "eng": {eng}, "fid": {fid}}
		for i := 0; i+1 < len(more); i += 2 {
			v.Set(more[i], more[i+1])
		}
		return v
	}
	try := []string{"id", "hole", "kind", "pattern", "level", "warning", "target", "title", "mode", "forbid", "pattern", "hole", "message", "no holes"}
	type call struct {
		name, method, path string
		form               func(eng, fid string) url.Values
	}
	calls := []call{
		{"bench", "POST", "/admin/rules/bench", func(eng, fid string) url.Values { return form(eng, fid) }},
		{"bench all", "POST", "/admin/rules/bench", func(eng, fid string) url.Values { return form(eng, "", "all", "1") }},
		{"try", "POST", "/admin/rules/try", func(eng, fid string) url.Values { return form(eng, fid, try...) }},
		{"findings", "GET", "/admin/rules/bench/findings?eng=", nil},
	}
	run := func(user, eng, fid string, c call) (int, string) {
		t.Helper()
		path, v := c.path, url.Values(nil)
		if c.form == nil {
			path += eng
		} else {
			v = c.form(eng, fid)
		}
		rec := e.do(t, user, c.method, path, v, nil)
		return rec.Code, rec.Body.String()
	}
	for _, c := range calls {
		if code, b := run("ann", "secret-client", ref.Dir, c); code != http.StatusOK {
			t.Fatalf("%s with On: %d %s", c.name, code, b)
		}
	}
	setAdminSight(t, e, "off")
	if rec := e.do(t, "ann", "GET", "/admin/rules", nil, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "secret-client") {
		t.Errorf("the page: %d, or its bench offers the other engagement", rec.Code)
	}
	for _, c := range calls {
		if code, b := run("ann", "secret-client", ref.Dir, c); code != http.StatusNotFound || strings.Contains(b, "hole") {
			t.Errorf("%s: %d %s", c.name, code, b)
		}
		if code, b := run("ann", "acme", fdir, c); code != http.StatusOK {
			t.Errorf("%s on their own: %d %s", c.name, code, b)
		}
		if code, _ := run("dora", "secret-client", ref.Dir, c); code != http.StatusOK {
			t.Errorf("%s by a director: %d", c.name, code)
		}
	}
}

// Structure refuses to drop a name in use: it names the findings the admin
// sees and counts those of other engagements. A rename that stops in another
// engagement does not say where.
func TestStructureInUseCounts(t *testing.T) {
	e, ref := sightEnv(t, setup(t))
	st := e.srv.Store
	for _, x := range [][2]string{{"acme", fdir}, {"secret-client", ref.Dir}} {
		if err := st.UpdateSection(x[0], x[1], "Impact", "Data loss.", "", wDora); err != nil {
			t.Fatal(err)
		}
	}
	setAdminSight(t, e, "off")
	slot := func(user string, v url.Values) string {
		t.Helper()
		v.Set("op", "save")
		rec := e.do(t, user, "POST", "/admin/structure", v, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", user, rec.Code)
		}
		return between(rec.Body.String(), `<span class="pstate error" title="`, "</span>")
	}
	drop := func() url.Values {
		v := e.structForm()
		v["section"] = slices.DeleteFunc(slices.Clone(v["section"]), func(x string) bool { return x == "Impact" })
		return v
	}
	if got := slot("ann", drop()); !strings.Contains(got, "is still used by: acme/F-001, 1 in other engagements. Change") || strings.Contains(got, "secret-client") {
		t.Errorf("ann reads %s", got)
	}
	if got := slot("dora", drop()); !strings.Contains(got, "is still used by: acme/F-001, secret-client/F-001. Change") {
		t.Errorf("dora reads %s", got)
	}

	if err := st.UpdateSection("secret-client", ref.Dir, "Business impact", "Fines.", "", wDora); err != nil {
		t.Fatal(err)
	}
	rename := func() url.Values {
		v := e.structForm()
		v["section"] = replaced(v["section"], "Impact", "Business impact")
		return v
	}
	if got := slot("ann", rename()); !strings.Contains(got, "in another engagement: ") || !strings.Contains(got, "text under both Impact and Business impact") || strings.Contains(got, "secret-client") {
		t.Errorf("a rename, ann reads %s", got)
	}
	if got := slot("dora", rename()); !strings.Contains(got, "engagements/secret-client F-001: ") {
		t.Errorf("a rename, dora reads %s", got)
	}
}

// System's row Database and files: the same run, each admin with the IDs they
// may see and a count of the rest.
func TestIntegrityCounts(t *testing.T) {
	e, ref := sightEnv(t, setup(t))
	for eng, dir := range map[string]string{"acme": fdir, "secret-client": ref.Dir} {
		if err := os.WriteFile(filepath.Join(e.dir, "engagements", eng, "findings", dir, "finding.md"), []byte("no front matter\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setAdminSight(t, e, "off")
	row := func(user string) string {
		t.Helper()
		return healthRowOf(t, e.do(t, user, "GET", "/admin/system", nil, nil).Body.String(), "Database and files")
	}
	e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil)
	for range 2 { // the run is kept for every admin
		if r := row("ann"); !strings.Contains(r, `title="2 unreadable findings">`) || !strings.Contains(r, `title="acme/F-001, 1 in other engagements">`) {
			t.Errorf("ann reads\n%s", r)
		}
		if r := row("dora"); !strings.Contains(r, `title="acme/F-001, secret-client/F-001">`) {
			t.Errorf("dora reads\n%s", r)
		}
	}
}

// System's rows that stop at one engagement: who does not see it is not told
// which, and reads neither git's message nor a path.
func TestHealthStopsInOtherEngagement(t *testing.T) {
	e, ref := sightEnv(t, setup(t))
	repo := filepath.Join(e.dir, "engagements", "secret-client")
	out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD:findings/"+ref.Dir+"/finding.md").Output()
	if err != nil {
		t.Fatal(err)
	}
	blob := strings.TrimSpace(string(out))
	if err := os.Remove(filepath.Join(repo, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	noFindings(t, e, "secret-client")
	row := func(user, name string) string {
		t.Helper()
		return healthRowOf(t, e.do(t, user, "GET", "/admin/system", nil, nil).Body.String(), name)
	}
	e.do(t, "dora", "POST", "/admin/system/check", url.Values{}, nil)
	const files = "engagements/secret-client/findings"
	if r := row("ann", "Git repositories"); !strings.Contains(r, `title="secret-client">`) || !strings.Contains(r, blob) {
		t.Fatalf("with On ann reads\n%s", r)
	}
	setAdminSight(t, e, "off")
	for _, name := range []string{"Git repositories", "Database and files"} {
		if r := row("ann", name); !strings.Contains(r, `<span class="tag bad">Error</span>`) || !strings.Contains(r, `title="another engagement">`) ||
			strings.Contains(r, "secret-client") || strings.Contains(r, blob) {
			t.Errorf("%s: ann reads\n%s", name, r)
		}
	}
	if r := row("dora", "Git repositories"); !strings.Contains(r, `title="secret-client">`) || !strings.Contains(r, blob) {
		t.Errorf("dora reads\n%s", r)
	}
	if r := row("dora", "Database and files"); !strings.Contains(r, "check failed") || !strings.Contains(r, files) {
		t.Errorf("dora reads\n%s", r)
	}
}

// noFindings makes the findings folder of eng one that cannot be read.
func noFindings(t *testing.T, e *env, eng string) {
	t.Helper()
	p := filepath.Join(e.dir, "engagements", eng, "findings")
	if err := os.RemoveAll(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A name is dropped while the findings of another engagement cannot be read:
// the refusal does not say where.
func TestStructureInUseUnread(t *testing.T) {
	e, _ := sightEnv(t, setup(t))
	noFindings(t, e, "secret-client")
	setAdminSight(t, e, "off")
	drop := func(user string) string {
		t.Helper()
		v := e.structForm()
		v["section"] = slices.DeleteFunc(slices.Clone(v["section"]), func(x string) bool { return x == "Impact" })
		v.Set("op", "save")
		rec := e.do(t, user, "POST", "/admin/structure", v, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", user, rec.Code)
		}
		return between(rec.Body.String(), `<span class="pstate error" title="`, "</span>")
	}
	if got := drop("ann"); !strings.Contains(got, "in another engagement: see the server log") || strings.Contains(got, "secret-client") {
		t.Errorf("ann reads %s", got)
	}
	if got := drop("dora"); !strings.Contains(got, "engagements/secret-client") {
		t.Errorf("dora reads %s", got)
	}
}

// Admin, Activity keeps the row of every engagement; the typed reason of a
// dismissal and a file's name are for who sees the engagement.
func TestActivityOtherEngagement(t *testing.T) {
	e, _ := sightEnv(t, setup(t))
	d := e.srv.Store.DB()
	for _, a := range [][3]string{ // as the store writes them
		{"check.dismiss", "/F-001", "hole · error · title · out of scope: pay.client.example"},
		{"check.restore", "/F-001", "hole · error · title · was out of scope: pay.client.example"},
		{"attachment.purge", "/F-001/pay-client.png", "1 earlier version"},
		{"attachment.purge", "/report/pay-client.png", "1 earlier version"},
		{"eng.member.role", "", "bob: lead"},
	} {
		for _, eng := range []string{"acme", "secret-client"} {
			if err := d.Audit("dora", a[0], eng+a[1], a[2]); err != nil {
				t.Fatal(err)
			}
		}
	}
	type row struct{ action, target, detail string }
	rows := regexp.MustCompile(`<td class="mono clip">([^<]+)</td><td class="clip" title="(secret-client[^"]*)">[^<]*</td><td class="clip" title="([^"]*)">`)
	reads := func(user string) (out []row) {
		t.Helper()
		b := e.do(t, user, "GET", "/admin/activity", nil, nil).Body.String()
		if n := strings.Count(b, "pay.client.example"); n < 4 { // acme's: ann is on its team
			t.Errorf("%s reads the reasons %d times", user, n)
		}
		wantAll(t, "their own engagement's rows", b, "acme/F-001/pay-client.png")
		for _, m := range rows.FindAllStringSubmatch(b, -1) {
			switch m[1] {
			case "check.dismiss", "check.restore", "attachment.purge", "eng.member.role":
				out = append(out, row{m[1], m[2], m[3]})
			}
		}
		return out
	}
	all := []row{ // newest first
		{"eng.member.role", "secret-client", "bob: lead"},
		{"attachment.purge", "secret-client/report/pay-client.png", "1 earlier version"},
		{"attachment.purge", "secret-client/F-001/pay-client.png", "1 earlier version"},
		{"check.restore", "secret-client/F-001", "hole · error · title · was out of scope: pay.client.example"},
		{"check.dismiss", "secret-client/F-001", "hole · error · title · out of scope: pay.client.example"},
	}
	cut := []row{
		{"eng.member.role", "secret-client", "bob: lead"},
		{"attachment.purge", "secret-client/report", "1 earlier version"},
		{"attachment.purge", "secret-client/F-001", "1 earlier version"},
		{"check.restore", "secret-client/F-001", ""},
		{"check.dismiss", "secret-client/F-001", ""},
	}
	if got := reads("ann"); !slices.Equal(got, all) {
		t.Errorf("with On ann reads %q", got)
	}
	setAdminSight(t, e, "off")
	if got := reads("ann"); !slices.Equal(got, cut) {
		t.Errorf("ann reads %q", got)
	}
	if got := reads("dora"); !slices.Equal(got, all) {
		t.Errorf("dora reads %q", got)
	}
}

// An admin who takes themselves off a team does not see the engagement any
// more: they land on the list, not on a 404.
func TestAdminSightOffLeavesTeam(t *testing.T) {
	e, _ := sightEnv(t, setup(t))
	leave := func() string {
		t.Helper()
		rec := e.do(t, "ann", "POST", "/e/acme/settings/team/remove", url.Values{"user": {"ann"}}, nil)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("leave: %d", rec.Code)
		}
		if m, err := e.srv.Store.Members("acme"); err != nil || slices.Contains(m, "ann") {
			t.Fatalf("the team: %q %v", m, err)
		}
		return rec.Header().Get("Location")
	}
	if to := leave(); to != "/e/acme/settings" {
		t.Errorf("with On: %s", to)
	}
	if err := e.srv.Store.DB().AddMembers("acme", "ann"); err != nil {
		t.Fatal(err)
	}
	setAdminSight(t, e, "off")
	if to := leave(); to != "/engagements" {
		t.Errorf("with Off: %s", to)
	}
}

// With the engagements of others hidden in clones, an admin's clone names
// their own once the switch is off.
func TestAdminSightOffCloneCommand(t *testing.T) {
	e, _ := sightEnv(t, setup(t))
	setClones(t, e, "hidden")
	addr := serveGit(t, e)
	old, git := pageClone(t, e, addr, "ann")
	if !strings.Contains(gitmodules(t, old), "secret-client") {
		t.Fatal("with On the clone does not name the other engagement: this test shows nothing")
	}
	setAdminSight(t, e, "off")
	now, _ := pageClone(t, e, addr, "ann")
	if gm := gitmodules(t, now); strings.Contains(gm, "secret-client") || !strings.Contains(gm, "engagements/acme") {
		t.Errorf(".gitmodules:\n%s", gm)
	}
	// such a clone takes no push: config.yaml is changed on the admin pages
	if out, err := git(now, "-c", "user.name=ann", "-c", "user.email=ann@yars.local", "commit", "-q", "--allow-empty", "-m", "settings"); err != nil {
		t.Fatalf("commit: %v\n%s", err, out)
	}
	if out, err := git(now, "push", "-q", "origin", "HEAD:main"); err == nil || !strings.Contains(out, "403") {
		t.Errorf("push: %v\n%s", err, out)
	}
	wayOut(t, old, git) // docs/git.md: the old clone has another history
}

// An admin who gives themselves the director role is told to every other
// enabled director; no other change of a role is.
func TestOwnDirectorRoleNotice(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	e.addUser(t, config.User{Username: "ann", Role: "pentester", IsAdmin: true})
	e.addUser(t, config.User{Username: "dirk", Role: "director"})
	e.addUser(t, config.User{Username: "gone", Role: "director"})
	if err := d.SetDisabled("gone", true); err != nil {
		t.Fatal(err)
	}
	role := func(who, whose, r string) {
		t.Helper()
		if rec := e.do(t, who, "POST", "/admin/users/"+whose+"/role", url.Values{"role": {r}}, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s makes %s a %s: %d", who, whose, r, rec.Code)
		}
	}
	count := func(u string) int {
		t.Helper()
		l, err := d.Notifications(u, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	role("ann", "ann", "reviewer")
	role("ann", "alice", "director")
	role("ann", "alice", "pentester")
	role("dora", "dora", "director") // was one before
	for _, u := range []string{"dora", "dirk", "ann", "alice", "gone"} {
		if n := count(u); n != 0 {
			t.Fatalf("%s has %d notices before", u, n)
		}
	}
	role("ann", "ann", "director")
	for u, want := range map[string]int{"dora": 1, "dirk": 1, "ann": 0, "alice": 0, "gone": 0} {
		if n := count(u); n != want {
			t.Errorf("%s has %d notices, want %d", u, n, want)
		}
	}
	l, _ := d.Notifications("dirk", 1)
	if len(l) != 1 || l[0].Event != notify.Access || l[0].Actor != "ann" || l[0].Text != "is a director now" {
		t.Fatalf("dirk's notice: %+v", l)
	}
	b := e.do(t, "dirk", "GET", "/notifications", nil, nil).Body.String()
	wantAll(t, "the notifications page", b, `<span class="tag nev-access">New director</span>`, "is a director now", "ann")
	css := e.do(t, "dirk", "GET", "/static/style.css", nil, nil).Body.String()
	wantAll(t, "style.css", css, ".tag.nev-access")
}
