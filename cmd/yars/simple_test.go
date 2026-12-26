package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
	"github.com/abno525/yars/internal/workflow"
)

// initSimple sets up a data folder with the simple workflow.
func initSimple(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var out bytes.Buffer
	if err := cmdInitOut([]string{"--simple", dir}, &out); err != nil {
		t.Fatal(err)
	}
	return dir
}

// yars init --simple writes the workflow key at the top of config.yaml and
// the database setting, commits the config, and says which workflow it set
// up; the flag goes before the folder.
func TestInitSimple(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := cmdInitOut([]string{"--simple", dir}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "initialised "+dir+" (simple workflow)\n" {
		t.Errorf("output %q", got)
	}
	b, err := os.ReadFile(config.ConfigPath(dir))
	if err != nil || !strings.HasPrefix(string(b), "workflow: simple\n") {
		t.Fatalf("config.yaml %v:\n%s", err, b)
	}
	cfg, err := config.Load(dir)
	if err != nil || !cfg.Simple() {
		t.Fatalf("config %+v %v", cfg, err)
	}
	if w, err := openDB(t, dir).Setting("workflow"); w != "simple" || err != nil {
		t.Fatalf("database setting %q %v", w, err)
	}
	if shown, err := exec.Command("git", "-C", dir, "show", "HEAD:.yars/config.yaml").Output(); err != nil || string(shown) != string(b) {
		t.Fatalf("committed config %v:\n%s", err, shown)
	}
	if st := testgit.Run(t, dir, "status", "--porcelain"); st != "" {
		t.Fatalf("not clean after init:\n%s", st)
	}
	// a flag after the folder is not taken for a second folder, and nothing
	// is set up
	late := t.TempDir()
	if err := cmdInitOut([]string{late, "--simple"}, &out); err == nil || !strings.Contains(err.Error(), "flags go before the folder") {
		t.Fatalf("flag after the folder: %v", err)
	}
	if _, err := os.Stat(config.ConfigPath(late)); err == nil {
		t.Fatal("a folder was set up")
	}
}

// handEdit commits config.yaml as body in the data folder, as an admin's
// edit on the server would land (an uncommitted one is put back to HEAD on
// start).
func handEdit(t *testing.T, dir string, body []byte) {
	t.Helper()
	if err := os.WriteFile(config.ConfigPath(dir), body, 0o644); err != nil {
		t.Fatal(err)
	}
	testgit.Run(t, dir, "commit", "-qam", "hand edit")
}

// serve does not start when config.yaml's workflow is not the one yars init
// set up (its database setting), whichever way, and says how to put it
// back; a folder whose two agree starts on its workflow.
func TestServeRefusesWorkflowMismatch(t *testing.T) {
	std, _ := yaml.Marshal(config.Default())
	simple := append([]byte("workflow: simple\n"), std...)

	dir := initSimple(t)
	handEdit(t, dir, std)
	r, _ := gitrepo.Open(dir)
	if _, _, _, err := startData(r); err == nil || err.Error() != "config.yaml says workflow standard but this data folder was set up with simple (yars init); put workflow: simple back" {
		t.Fatalf("simple folder, standard config: %v", err) // fatal: yars serve below would serve
	}
	// through yars serve: it stops before it listens
	if err := cmdServe([]string{"--data", dir, "--addr", "127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), "put workflow: simple back") {
		t.Errorf("yars serve: %v", err)
	}

	dir = t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	handEdit(t, dir, simple)
	r, _ = gitrepo.Open(dir)
	if _, _, _, err := startData(r); err == nil || err.Error() != "config.yaml says workflow simple but this data folder was set up with standard (yars init); put workflow: standard back" {
		t.Errorf("standard folder, simple config: %v", err)
	}

	r, _ = gitrepo.Open(initSimple(t))
	cfg, d, st, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if !cfg.Simple() || !st.Flow().Simple {
		t.Fatalf("a simple folder starts on %s", st.Flow().Name())
	}
}

// A data folder whose database is missing (yars.db deleted, or the folder
// copied without it) gets a new one that holds no accounts or states yet:
// it takes the workflow config.yaml names, as yars init records it. A
// simple folder then refuses roles and starts on the simple workflow; a
// standard one stays standard.
func TestNewDatabaseTakesConfigWorkflow(t *testing.T) {
	dropDB := func(dir string) {
		for _, p := range []string{db.Path(dir), db.Path(dir) + "-wal", db.Path(dir) + "-shm"} {
			os.Remove(p)
		}
		if _, err := os.Stat(db.Path(dir)); err == nil {
			t.Fatal("yars.db still there")
		}
	}
	start := func(dir string) (config.Config, *db.DB, *store.Store) {
		t.Helper()
		r, _ := gitrepo.Open(dir)
		cfg, d, st, err := startData(r)
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		t.Cleanup(func() { d.Close() })
		return cfg, d, st
	}

	dir := initSimple(t)
	dropDB(dir)
	var out bytes.Buffer
	if err := cmdUseradd([]string{"--data", dir, "--role", "pentester", "carl"}, strings.NewReader("password-1\n"), &out); err == nil || err.Error() != "the simple workflow has no roles" {
		t.Errorf("useradd --role pentester on a new database: %v", err)
	}

	dir = initSimple(t)
	dropDB(dir)
	cfg, d, st := start(dir)
	if !cfg.Simple() || !st.Flow().Simple {
		t.Errorf("a simple folder with a new database starts on %s", st.Flow().Name())
	}
	if w, err := d.Setting("workflow"); w != "simple" || err != nil {
		t.Errorf("the new database's setting %q %v", w, err)
	}

	dir = t.TempDir()
	if err := initData(dir); err != nil {
		t.Fatal(err)
	}
	dropDB(dir)
	cfg, d, st = start(dir)
	if cfg.Simple() || st.Flow().Simple {
		t.Errorf("a standard folder with a new database starts on %s", st.Flow().Name())
	}
	if w, err := d.Setting("workflow"); w != "" || err != nil {
		t.Errorf("standard: the new database's setting %q %v", w, err)
	}
}

// In the simple workflow useradd stores a director, with --role director or
// without --role; any other role is refused. Its output and audit name the
// admin flag only.
func TestUseraddSimple(t *testing.T) {
	dir := initSimple(t)
	add := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := cmdUseradd(append([]string{"--data", dir}, args...), strings.NewReader("password-1\n"), &out)
		return out.String(), err
	}
	for want, args := range map[string][]string{
		"password: \nadded anna (admin)\n": {"--admin", "anna"},
		"password: \nadded ben\n":          {"ben"},
		"password: \nadded dave\n":         {"--role", "director", "dave"},
	} {
		// a piped password is a temporary one
		if out, err := add(args...); err != nil || out != want+"the first login asks for a new password\n" {
			t.Errorf("%v: %q %v", args, out, err)
		}
	}
	for _, args := range [][]string{{"--role", "pentester", "carl"}, {"--role", "reviewer", "--admin", "eve"}, {"--role", "admin", "fay"}} {
		if _, err := add(args...); err == nil || err.Error() != "the simple workflow has no roles" {
			t.Errorf("%v: %v", args, err)
		}
	}
	d := openDB(t, dir)
	for name, admin := range map[string]bool{"anna": true, "ben": false, "dave": false} {
		if u, ok, _ := d.User(name); !ok || u.Role != "director" || u.IsAdmin != admin {
			t.Errorf("%s: %+v", name, u)
		}
	}
	for _, name := range []string{"carl", "eve", "fay"} {
		if _, ok, _ := d.User(name); ok {
			t.Errorf("%s added", name)
		}
	}
	l, _ := d.AuditLog(10)
	details := map[string]string{}
	for _, e := range l {
		if e.Action == "user.add" {
			details[e.Target] = e.Detail
		}
	}
	if len(details) != 3 || details["anna"] != "admin" || details["ben"] != "" || details["dave"] != "" {
		t.Fatalf("audit %+v", l)
	}
}

// yars role is refused in the simple workflow, whatever the role; the
// account stays a director.
func TestRoleRefusedSimple(t *testing.T) {
	dir := initSimple(t)
	var out bytes.Buffer
	if err := cmdUseradd([]string{"--data", dir, "ben"}, strings.NewReader("password-1\n"), &out); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"pentester", "director"} {
		if err := cmdRole([]string{"--data", dir, "ben", role}, &out); err == nil || err.Error() != "the simple workflow has no roles" {
			t.Errorf("%s: %v", role, err)
		}
	}
	d := openDB(t, dir)
	if u, _, _ := d.User("ben"); u.Role != "director" {
		t.Fatalf("ben is a %s", u.Role)
	}
	if l, _ := d.AuditLog(10); len(l) != 1 || l[0].Action != "user.add" {
		t.Fatalf("audit %+v", l)
	}
}

// yars seed --simple builds a data folder of the simple workflow that
// starts (config.yaml and the database agree), with two directors and the
// simple workflow's states only.
func TestSeedSimple(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	var out bytes.Buffer
	if err := cmdSeed([]string{"--simple", "--data", dir, "--engagements", "2", "--findings", "12", "--messages", "10"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `; users dir1, dir2 (password `) || strings.Contains(out.String(), `"password"`) {
		t.Errorf("output %q", out.String())
	}
	r, _ := gitrepo.Open(dir)
	cfg, d, st, err := startData(r)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if !cfg.Simple() || !st.Flow().Simple {
		t.Fatalf("seeded folder runs the %s workflow", st.Flow().Name())
	}
	users, _ := d.Users()
	if len(users) != 2 {
		t.Fatalf("users %+v", users)
	}
	for _, u := range users {
		if u.Role != "director" || u.IsAdmin != (u.Username == "dir1") {
			t.Errorf("user %+v", u)
		}
	}
	for _, e := range []string{"e001", "e002"} {
		refs, err := st.ListFindings(e)
		if err != nil || len(refs) != 12 {
			t.Fatalf("%s: %d findings %v", e, len(refs), err)
		}
		for _, ref := range refs {
			if s := ref.F.Meta.Status; !slices.Contains(workflow.Flow{Simple: true}.AllStatuses(), s) || len(ref.F.Meta.Reviewers) != 0 {
				t.Errorf("%s/%s: %s, reviewers %v", e, ref.F.Meta.ID, s, ref.F.Meta.Reviewers)
			}
		}
	}
}

// yars export --mark in the simple workflow: any account marks the exported
// complete findings reported, and a missing --as names no role.
func TestExportMarkSimple(t *testing.T) {
	dir := initSimple(t)
	d := openDB(t, dir)
	if err := d.AddUser(config.User{Username: "ben", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	r, _ := gitrepo.Open(dir)
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, cfg, d)
	a := gitrepo.Author{Name: "ben", Email: "ben@yars.local"}
	st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a)
	ref, err := st.CreateFinding("acme", "SQL injection", a)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "engagements", "acme", "findings", ref.Dir, "finding.md"))
	if err := d.TxFor("acme", func(tx *db.Tx) error {
		return tx.PutState("acme", "F-001", db.State{Status: "complete", ApprovedHash: store.ContentHash(raw)})
	}); err != nil {
		t.Fatal(err)
	}
	marking(t, dir) // a file destination marks only when its file says so
	out := filepath.Join(t.TempDir(), "r.html")
	var log bytes.Buffer
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "--mark", "acme"}, &log); code != 2 || err == nil || err.Error() != "--mark needs --as <account>" {
		t.Fatalf("no --as: code %d err %v", code, err)
	}
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "--mark", "--as", "ben", "acme"}, &log); code != 0 || err != nil || !strings.Contains(log.String(), "marked reported F-001") {
		t.Fatalf("code %d err %v: %s", code, err, log.String())
	}
	if s, _ := d.State("acme", "F-001"); s.Status != "reported" {
		t.Fatalf("F-001 is %s", s.Status)
	}
}

// yars init without --simple writes the same config.yaml as before (no
// workflow key), no database setting, and says what it always said.
func TestInitStandardUnchanged(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := cmdInitOut([]string{dir}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "initialised "+dir+"\n" {
		t.Errorf("output %q", got)
	}
	want, _ := yaml.Marshal(config.Default())
	b, err := os.ReadFile(config.ConfigPath(dir))
	if err != nil || string(b) != string(want) || strings.Contains(string(b), "workflow") {
		t.Fatalf("config.yaml %v:\n%s", err, b)
	}
	if cfg, _ := config.Load(dir); cfg.Simple() {
		t.Fatal("standard init runs the simple workflow")
	}
	if w, err := openDB(t, dir).Setting("workflow"); w != "" || err != nil {
		t.Fatalf("database setting %q %v", w, err)
	}
	// initData, which tests call, is the standard init
	other := t.TempDir()
	if err := initData(other); err != nil {
		t.Fatal(err)
	}
	if b2, _ := os.ReadFile(config.ConfigPath(other)); string(b2) != string(want) {
		t.Fatalf("initData config:\n%s", b2)
	}
}
