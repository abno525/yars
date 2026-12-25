package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/secret"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
	"github.com/abno525/yars/internal/workflow"
)

// The hook maps GIT_DIR to its engagement even when the data path goes
// through a symlink (git hands the hook the physical path).
func TestEngOfGitDirSymlink(t *testing.T) {
	real := t.TempDir()
	os.MkdirAll(filepath.Join(real, "engagements", "acme", ".git"), 0o755)
	link := filepath.Join(t.TempDir(), "data")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symlinks here")
	}
	if got := engOfGitDir(link, filepath.Join(real, "engagements", "acme", ".git")); got != "acme" {
		t.Fatalf("got %q", got)
	}
	if got := engOfGitDir(link, filepath.Join(real, ".git")); got != "" {
		t.Fatalf("main repo mapped to %q", got)
	}
}

// init creates the database next to the config: private and never in git.
func TestInitCreatesDatabase(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(db.Path(dir))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("database %v %v", info, err)
	}
	if st := testgit.Run(t, dir, "status", "--porcelain"); st != "" {
		t.Fatalf("database not ignored: %s", st)
	}
	if _, err := os.Stat(filepath.Join(dir, ".yars", "users.yaml")); err == nil {
		t.Fatal("init still writes users.yaml")
	}
	// the secret key exists, is private and is never tracked
	info, err = os.Stat(secret.KeyPath(dir))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secret key %v %v", info, err)
	}
	if _, err := testgit.Try(dir, "check-ignore", ".yars/secret.key"); err != nil {
		t.Fatalf("secret key not ignored: %v", err)
	}
}

// The files kept outside git are never in the main repository's status, which
// would otherwise list each of them as a file to add.
func TestInitIgnoresEvidence(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{".yars/evidence/acme/" + strings.Repeat("0a", 32), ".yars/issued/acme/1.0.pdf", ".yars/views/" + strings.Repeat("0a", 16) + "/.git/HEAD", ".yars/work/yars-backup-1/backup.zip"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(rel)), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, rel), "%PDF-1.7")
		if st, err := gitIn(dir, "status", "--porcelain"); err != nil || st != "" {
			t.Fatalf("%s is not ignored: %v\n%s", rel, err, st)
		}
		if got, err := gitIn(dir, "check-ignore", rel); err != nil || got != rel {
			t.Fatalf("check-ignore: %q %v", got, err)
		}
	}
}

// A new data folder hides the engagements of others in clones; the simple
// workflow, where everyone sees all of them, has no such setting.
func TestInitHidesEngagements(t *testing.T) {
	for simple, want := range map[bool]string{false: "on", true: ""} {
		dir := t.TempDir()
		if err := initDataMode(dir, simple); err != nil {
			t.Fatal(err)
		}
		d := openDB(t, dir)
		if v, err := d.Setting(db.HideEngagementsKey); err != nil || v != want {
			t.Errorf("simple %v: %q %v", simple, v, err)
		}
		if w, err := simpleData(d); err != nil || w != simple {
			t.Errorf("simple %v: the workflow setting says %v %v", simple, w, err)
		}
	}
}

// In a new data folder an admin who is no director sees their own engagements;
// the simple workflow has no such setting.
func TestInitAdminSight(t *testing.T) {
	for simple, want := range map[bool]string{false: "off", true: ""} {
		dir := t.TempDir()
		if err := initDataMode(dir, simple); err != nil {
			t.Fatal(err)
		}
		if v, err := openDB(t, dir).Setting(db.AdminsSeeAllKey); err != nil || v != want {
			t.Errorf("simple %v: %q %v", simple, v, err)
		}
	}
}

// A project that is made a data folder keeps the lines of its .gitignore:
// the server's follow them, and all is committed. A new folder gets the
// server's lines alone.
func TestInitKeepsGitignore(t *testing.T) {
	// a line that changes is added to the file of every server at its next start
	if want := "# accounts, tokens, chat and workflow state stay on the server\n.yars/yars.db*\n.yars/users.yaml\n.yars/tokens.yaml\n.yars/secret.key\n" +
		".yars/evidence/\n.yars/issued/\n.yars/views/\n.yars/work/\n"; serverIgnore != want {
		t.Errorf("the lines YARS writes:\n%s", serverIgnore)
	}
	for _, simple := range []bool{false, true} {
		dir := t.TempDir()
		r, err := gitrepo.Init(dir)
		if err != nil {
			t.Fatal(err)
		}
		gi := filepath.Join(dir, ".gitignore")
		if err := os.WriteFile(gi, []byte("node_modules/\n*.log"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := r.Commit([]string{".gitignore"}, "first", system); err != nil {
			t.Fatal(err)
		}
		if err := initDataMode(dir, simple); err != nil {
			t.Fatalf("simple %v: %v", simple, err)
		}
		want := "node_modules/\n*.log\n" + serverIgnore
		if b, err := os.ReadFile(gi); err != nil || string(b) != want {
			t.Errorf("simple %v: .gitignore %v:\n%s", simple, err, b)
		}
		if got, err := gitIn(dir, "show", "HEAD:.gitignore"); err != nil || got != strings.TrimSpace(want) {
			t.Errorf("simple %v: committed .gitignore %v:\n%s", simple, err, got)
		}
		if st, err := gitIn(dir, "status", "--porcelain"); err != nil || st != "" {
			t.Errorf("simple %v: not clean after init: %v\n%s", simple, err, st)
		}

		dir = t.TempDir()
		if err := initDataMode(dir, simple); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(dir, ".gitignore")); err != nil || string(b) != serverIgnore {
			t.Errorf("simple %v: a new folder's .gitignore %v:\n%s", simple, err, b)
		}
	}
}

// A project whose ignore rules match what init commits is refused before
// anything is written: half an init would read as a whole one, and the next
// start would put the project's uncommitted work back to its last commit.
// Without the line the same command works.
func TestInitRefusesIgnoredPaths(t *testing.T) {
	for line, path := range map[string]string{
		".*":            ".yars/exporters/confluence.yaml",
		".yars/":        ".yars/exporters/confluence.yaml",
		"*.yaml":        ".yars/exporters/confluence.yaml",
		"engagements/":  "engagements/.gitkeep",
		"/engagements":  "engagements/.gitkeep",
		"*\n!/main.go":  ".yars/exporters/confluence.yaml",
		"/engagements*": "engagements/.gitkeep",
	} {
		t.Run(line, func(t *testing.T) {
			dir := t.TempDir()
			r, err := gitrepo.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			src, gi := filepath.Join(dir, "main.go"), filepath.Join(dir, ".gitignore")
			write(t, src, "package main\n")
			write(t, gi, line+"\n")
			if err := r.Commit([]string{"main.go", ".gitignore"}, "first", system); err != nil {
				t.Fatal(err)
			}
			const edited = "package main\n\n// work not yet committed\n"
			write(t, src, edited)

			want := "git ignores " + path + " in " + dir
			if err := initDataMode(dir, false); err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Fatalf("yars init: %v", err)
			}
			if ents, err := os.ReadDir(dir); err != nil || len(ents) != 3 {
				t.Errorf("in the folder after it: %v %v", ents, err)
			}
			if b, err := os.ReadFile(gi); err != nil || string(b) != line+"\n" {
				t.Errorf(".gitignore after it: %q %v", b, err)
			}
			if staged, err := gitIn(dir, "diff", "--cached", "--name-only"); err != nil || staged != "" {
				t.Errorf("staged after it: %q %v", staged, err)
			}

			write(t, gi, "node_modules/\n")
			if err := initDataMode(dir, false); err != nil {
				t.Fatalf("yars init without the line: %v", err)
			}
			if b, err := os.ReadFile(src); err != nil || string(b) != edited {
				t.Errorf("main.go after it: %q %v", b, err)
			}
			if files, err := gitIn(dir, "ls-files"); err != nil || !strings.Contains(files, ".yars/exporters/confluence.yaml") || !strings.Contains(files, "engagements/.gitkeep") {
				t.Errorf("in git after it: %v\n%s", err, files)
			}
		})
	}
}

// The rule can be in another file than .gitignore (the repository's
// info/exclude, the account's own): the message gives the command that shows
// where it is.
func TestInitNamesTheRuleThatIgnores(t *testing.T) {
	dir := t.TempDir()
	if _, err := gitrepo.Init(dir); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, ".git", "info", "exclude"), "engagements/\n")
	err := initDataMode(dir, false)
	if err == nil || !strings.Contains(err.Error(), "git check-ignore -v engagements/.gitkeep") || strings.Contains(err.Error(), ".gitignore") {
		t.Fatalf("yars init: %v", err)
	}
	if shown, err := gitIn(dir, "check-ignore", "-v", "engagements/.gitkeep"); err != nil || !strings.Contains(shown, "info/exclude:1:engagements/") {
		t.Fatalf("the command of the message: %q %v", shown, err)
	}
}

// The admin flag is set at useradd or with yars admin; user changes are
// audited.
func TestAdminCommand(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmdUseradd([]string{"--data", dir, "--role", "pentester", "--admin", "ann"}, strings.NewReader("password-1\n"), &out); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	if u, _, _ := d.User("ann"); !u.IsAdmin || u.Role != "pentester" {
		t.Fatalf("ann %+v", u)
	}
	// a second admin: the last one keeps the flag (TestCLILastAdminStays)
	if err := cmdUseradd([]string{"--data", dir, "--role", "director", "--admin", "bea"}, strings.NewReader("password-1\n"), &out); err != nil {
		t.Fatal(err)
	}
	if err := cmdAdmin([]string{"--data", dir, "ann", "off"}, &out); err != nil {
		t.Fatal(err)
	}
	if u, _, _ := d.User("ann"); u.IsAdmin {
		t.Fatal("admin flag still on")
	}
	if err := cmdAdmin([]string{"--data", dir, "ann", "maybe"}, &out); err == nil {
		t.Fatal("bad value accepted")
	}
	l, _ := d.AuditLog(10)
	if len(l) != 3 || l[0].Action != "user.admin" || l[1].Action != "user.add" || l[2].Action != "user.add" || l[2].Detail != "role pentester, admin" {
		t.Fatalf("audit %+v", l)
	}
}

// yars token add makes scoped tokens; revoke --id drops one.
func TestTokenCommandScopes(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	d.AddUser(config.User{Username: "bob", Role: "reviewer"})
	var out bytes.Buffer
	if code, err := cmdToken([]string{"add", "--data", dir, "--kind", "git", "--scopes", "read", "--engagements", "acme", "--days", "30", "bob"}, &out); code != 0 {
		t.Fatal(code, err)
	}
	if code, _ := cmdToken([]string{"add", "--data", dir, "--scopes", "fly", "bob"}, &out); code == 0 {
		t.Fatal("bad scope accepted")
	}
	ts, _ := d.UserTokens("bob")
	if len(ts) != 1 || ts[0].Kind != "git" || !ts[0].ReadOnly() || ts[0].Expires == "" || ts[0].Engagements[0] != "acme" {
		t.Fatalf("tokens %+v", ts)
	}
	// list names each token by the id revoke --id takes (backlog, M9)
	var list bytes.Buffer
	if code, err := cmdToken([]string{"list", "--data", dir}, &list); code != 0 {
		t.Fatal(code, err)
	}
	if !strings.HasPrefix(list.String(), strconv.FormatInt(ts[0].ID, 10)+"\tbob\tgit\t") {
		t.Fatalf("list does not start with the token's id:\n%s", list.String())
	}
	// revoke --id takes that token only (review: with one token, revoking
	// every one would pass)
	if code, err := cmdToken([]string{"add", "--data", dir, "--kind", "mcp", "bob"}, &out); code != 0 {
		t.Fatal(code, err)
	}
	if code, err := cmdToken([]string{"revoke", "--data", dir, "--id", strconv.FormatInt(ts[0].ID, 10), "bob"}, &out); code != 0 {
		t.Fatal(code, err)
	}
	if left, _ := d.UserTokens("bob"); len(left) != 1 || left[0].ID == ts[0].ID || left[0].Kind != "mcp" {
		t.Fatalf("after revoke --id %+v", left)
	}
}

// Revoking the tokens of an account that does not exist is an error (a
// typo would otherwise look like success), and writes no audit entry
// (backlog, M9).
func TestTokenRevokeUnknownUser(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for _, args := range [][]string{{"revoke", "--data", dir, "bobb"}, {"revoke", "--data", dir, "--id", "7", "bobb"}} {
		if code, err := cmdToken(args, &out); code != 1 || err == nil || err.Error() != "unknown user bobb" {
			t.Errorf("%v: code %d err %v", args, code, err)
		}
	}
	if log, _ := openDB(t, dir).AuditLog(10); len(log) != 0 {
		t.Fatalf("audit %+v", log)
	}
	// a database that does not answer is said as such, not as an unknown
	// account (D9; review)
	if _, err := openDB(t, dir).Exec("ALTER TABLE users RENAME TO users_away"); err != nil {
		t.Fatal(err)
	}
	if code, err := cmdToken([]string{"revoke", "--data", dir, "bob"}, &out); code != 1 || err == nil || strings.Contains(err.Error(), "unknown user") {
		t.Fatalf("code %d err %v", code, err)
	}
}

// A .gitignore written by an older YARS has an older comment over the same
// lines: it is replaced by the current one, not joined by it; the other
// lines stay, and a second run changes nothing (backlog, M9).
func TestIgnoreReplacesOldComment(t *testing.T) {
	for _, old := range []string{"# password hashes stay on the server", "# password hashes and API tokens stay on the server"} {
		dir := t.TempDir()
		gi := filepath.Join(dir, ".gitignore")
		os.WriteFile(gi, []byte("node_modules/\n"+old+"\n.yars/users.yaml\n"), 0o644)
		if changed, err := writeIgnore(dir); !changed || err != nil {
			t.Fatalf("%s: %v %v", old, changed, err)
		}
		b, _ := os.ReadFile(gi)
		got := string(b)
		if strings.Contains(got, old) || strings.Count(got, "# ") != 1 || !strings.HasPrefix(got, "node_modules/\n# accounts, tokens, chat and workflow state stay on the server\n.yars/users.yaml\n") {
			t.Fatalf("%s:\n%s", old, got)
		}
		if changed, _ := writeIgnore(dir); changed {
			t.Fatalf("%s: a second run changed it", old)
		}
	}
}

// The next start of a data folder made before evidence, issued reports, clone
// views and the work folder adds their lines, in one commit, after the lines
// that are there.
func TestIgnoreAddsNewLines(t *testing.T) {
	dir := t.TempDir()
	r, err := gitrepo.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	const before = "# accounts, tokens, chat and workflow state stay on the server\n.yars/yars.db*\n.yars/users.yaml\n.yars/tokens.yaml\n.yars/secret.key\n*.log\n"
	write(t, filepath.Join(dir, ".gitignore"), before)
	if err := r.Commit([]string{".gitignore"}, "init", system); err != nil {
		t.Fatal(err)
	}
	for _, start := range []string{"first", "second"} {
		if err := ensureIgnored(r); err != nil {
			t.Fatal(err)
		}
		if got, err := gitIn(dir, "show", "HEAD:.gitignore"); err != nil || got+"\n" != before+".yars/evidence/\n.yars/issued/\n.yars/views/\n.yars/work/\n" {
			t.Fatalf("%s start: .gitignore %v:\n%s", start, err, got)
		}
		if n, err := gitIn(dir, "rev-list", "--count", "HEAD"); err != nil || n != "2" {
			t.Fatalf("%s start: %s commits %v", start, n, err)
		}
	}
}

// A script rule that cannot run is reported for each finding it was to
// check, and an error-level one fails the run: only the rules' own load
// problems are printed once (M34 review of 0ae5430).
func TestLintShowsScriptFailure(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	rdir := filepath.Join(dir, ".yars", "rules")
	os.MkdirAll(rdir, 0o755) // init writes no rules, so no folder
	os.WriteFile(filepath.Join(rdir, "boom.yaml"), []byte("- id: boom\n  level: error\n  script: boom.sh\n"), 0o644)
	os.WriteFile(filepath.Join(rdir, "boom.sh"), []byte("#!/bin/sh\necho kaputt >&2\nexit 3\n"), 0o755)
	r, _ := gitrepo.Open(dir)
	st := store.New(r, config.Default(), nil)
	a := gitrepo.Author{Name: "t", Email: "t@t"}
	st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a)
	st.CreateFinding("acme", "Good title", a)
	var out bytes.Buffer
	code, err := cmdLint([]string{"--data", dir, "--all"}, &out)
	if code != 1 || err != nil || !strings.Contains(out.String(), "acme/F-001 error boom: rule failed") {
		t.Fatalf("code %d err %v:\n%s", code, err, out.String())
	}
}

// A scope is one engagement or finding: an engagement with no findings yet
// is checked (0 findings), a second scope or a scope with --staged is
// refused for what it is (M34 review of 1748f2e and d9a5d10).
func TestLintScopeMessages(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	r, _ := gitrepo.Open(dir)
	store.New(r, config.Default(), nil).CreateEngagement(store.Engagement{ID: "new", Name: "New"}, gitrepo.Author{Name: "t", Email: "t@t"})
	var out bytes.Buffer
	if code, err := cmdLint([]string{"--data", dir, "new"}, &out); code != 0 || err != nil || !strings.Contains(out.String(), "0 finding(s) checked") {
		t.Errorf("an empty engagement: code %d err %v", code, err)
	}
	for args, want := range map[string][]string{
		"one scope only":            {"--data", dir, "new", "F-001"},
		"it takes no scope":         {"--staged", "new"},
		"flags go before the scope": {"--data", dir, "new", "--all"},
	} {
		if code, err := cmdLint(want, &out); code != 2 || err == nil || !strings.Contains(err.Error(), args) {
			t.Errorf("%v: code %d err %v", want, code, err)
		}
	}
}

func openDB(t *testing.T, dir string) *db.DB {
	t.Helper()
	d, err := db.Open(db.Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// A database that cannot be read is said to be the trouble, not an account
// that is not there, and nobody is asked for a password first.
func TestAccountCommandsDatabaseError(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := openDB(t, dir).Exec("ALTER TABLE users RENAME COLUMN email TO gone"); err != nil {
		t.Fatal(err)
	}
	for name, cmd := range map[string]func([]string, io.Reader, io.Writer) error{"passwd": cmdPasswd, "useradd": cmdUseradd} {
		in := strings.NewReader("password-1\n")
		if err := cmd([]string{"--data", dir, "bob"}, in, io.Discard); err == nil || !strings.Contains(err.Error(), "no such column") {
			t.Errorf("%s: %v", name, err)
		}
		if in.Len() == 0 {
			t.Errorf("%s: the password was read", name)
		}
	}
}

// Accounts live in the database and are managed with useradd, passwd, role
// and userdel.
func TestUserCommands(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmdUseradd([]string{"--data", dir, "--role", "reviewer", "bob"}, strings.NewReader("password-1\n"), &out); err != nil {
		t.Fatal(err)
	}
	if err := cmdUseradd([]string{"--data", dir, "--role", "reviewer", "bob"}, strings.NewReader("password-1\n"), &out); err == nil {
		t.Fatal("duplicate user")
	}
	if err := cmdUseradd([]string{"--data", dir, "--role", "admin", "eve"}, strings.NewReader("password-1\n"), &out); err == nil {
		t.Fatal("unknown role accepted")
	}
	d := openDB(t, dir)
	u, ok, _ := d.User("bob")
	if !ok || u.Role != "reviewer" || u.PasswordHash == "" || u.PasswordHash == "password-1" {
		t.Fatalf("bob %+v", u)
	}
	if err := cmdPasswd([]string{"--data", dir, "bob"}, strings.NewReader("password-2\n"), &out); err != nil {
		t.Fatal(err)
	}
	if u2, _, _ := d.User("bob"); u2.PasswordHash == u.PasswordHash {
		t.Fatal("password unchanged")
	}
	if err := cmdRole([]string{"--data", dir, "bob", "director"}, &out); err != nil {
		t.Fatal(err)
	}
	if u3, _, _ := d.User("bob"); u3.Role != "director" {
		t.Fatalf("role %q", u3.Role)
	}
	if err := cmdUserdel([]string{"--data", dir, "bob"}, &out); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := d.User("bob"); ok {
		t.Fatal("bob not deleted")
	}
	if err := cmdUserdel([]string{"--data", dir, "bob"}, &out); err == nil {
		t.Fatal("deleting a missing user succeeded")
	}
}

// useradd takes the email address the website takes and refuses another before
// it asks for a password: it would be the author of the account's commits and
// where its notices go.
func TestUseraddEmail(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	for _, bad := range []string{"bob", "bob@", "Bob <bob@example.com>", "a@example.com, b@example.com"} {
		in := strings.NewReader("password-1\n")
		if err := cmdUseradd([]string{"--data", dir, "--email", bad, "bob"}, in, io.Discard); err == nil || !strings.Contains(err.Error(), "invalid email") {
			t.Errorf("%q: %v", bad, err)
		}
		if in.Len() == 0 {
			t.Errorf("%q: the password was read", bad)
		}
		if _, ok, _ := d.User("bob"); ok {
			t.Fatalf("%q: bob was added", bad)
		}
	}
	for name, given := range map[string]string{"bob": " bob@example.com ", "cy": ""} {
		if err := cmdUseradd([]string{"--data", dir, "--email", given, name}, strings.NewReader("password-1\n"), io.Discard); err != nil {
			t.Fatalf("%q: %v", given, err)
		}
		if u, _, _ := d.User(name); u.Email != strings.TrimSpace(given) {
			t.Errorf("%q is stored as %q", given, u.Email)
		}
	}
}

// useradd and passwd ask for a password as the website does: 10 characters
// at least (characters, not bytes) and 72 bytes at most (bcrypt's limit);
// another is refused with the reason and changes nothing.
func TestCLIPasswordLength(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	const short, long = "password: at least 10 characters", "password: at most 72 bytes"
	pw72 := strings.Repeat("abcdefghi", 8)
	for _, pw := range []string{pw72 + "x", strings.Repeat("ä", 37)} {
		if err := cmdUseradd([]string{"--data", dir, "bob"}, strings.NewReader(pw+"\n"), &out); err == nil || err.Error() != long {
			t.Fatalf("useradd with %d bytes: %v", len(pw), err)
		}
	}
	if err := cmdUseradd([]string{"--data", dir, "bob"}, strings.NewReader("change-me\n"), &out); err == nil || err.Error() != short {
		t.Fatalf("useradd with 9 characters: %v", err)
	}
	d := openDB(t, dir)
	if _, ok, _ := d.User("bob"); ok {
		t.Fatal("bob added with a short password")
	}
	if err := cmdUseradd([]string{"--data", dir, "bob"}, strings.NewReader("change-me!\n"), &out); err != nil {
		t.Fatalf("useradd with 10 characters: %v", err)
	}
	u, _, _ := d.User("bob")
	for _, pw := range []string{"123456789", "äääääääää"} {
		if err := cmdPasswd([]string{"--data", dir, "bob"}, strings.NewReader(pw+"\n"), &out); err == nil || err.Error() != short {
			t.Fatalf("passwd %q: %v", pw, err)
		}
	}
	if u2, _, _ := d.User("bob"); u2.PasswordHash != u.PasswordHash {
		t.Fatal("password changed to a short one")
	}
	if err := cmdPasswd([]string{"--data", dir, "bob"}, strings.NewReader("1234567890\n"), &out); err != nil {
		t.Fatalf("passwd with 10 characters: %v", err)
	}
	u3, _, _ := d.User("bob")
	if u3.PasswordHash == u.PasswordHash {
		t.Fatal("password unchanged")
	}
	if err := cmdPasswd([]string{"--data", dir, "bob"}, strings.NewReader(pw72+"x\n"), &out); err == nil || err.Error() != long {
		t.Fatalf("passwd with 73 bytes: %v", err)
	}
	if u4, _, _ := d.User("bob"); u4.PasswordHash != u3.PasswordHash {
		t.Fatal("password changed to a long one")
	}
	if err := cmdPasswd([]string{"--data", dir, "bob"}, strings.NewReader(pw72+"\n"), &out); err != nil {
		t.Fatalf("passwd with 72 bytes: %v", err)
	}
}

func TestExportCLI(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"docx.yaml", "confluence.yaml"} {
		if _, err := os.Stat(filepath.Join(dir, ".yars", "exporters", f)); err != nil {
			t.Fatalf("default exporter %s missing", f)
		}
	}
	r, _ := gitrepo.Open(dir)
	d := openDB(t, dir)
	st := store.New(r, config.Default(), d)
	a := gitrepo.Author{Name: "t", Email: "t@t"}
	st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a)
	st.CreateFinding("acme", "SQL injection", a)
	// only finished findings are exported (R10)
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-001", db.State{Status: "complete"}) }); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "r.html")
	var log bytes.Buffer
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme", "F-001-sql-injection"}, &log); err != nil || code != 0 {
		t.Fatalf("code %d err %v: %s", code, err, log.String())
	}
	if b, _ := os.ReadFile(out); !strings.Contains(string(b), "SQL injection") {
		t.Fatalf("output %q", b)
	}
	if code, _ := cmdExport([]string{"--data", dir, "--exporter", "nope", "acme"}, &log); code == 0 {
		t.Fatal("unknown exporter accepted")
	}
	// a withdrawn finding is never exported, even when named
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-001", db.State{Status: workflow.Withdrawn}) }); err != nil {
		t.Fatal(err)
	}
	out2 := filepath.Join(t.TempDir(), "r.html")
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out2, "acme", "F-001-sql-injection"}, &log); code == 0 || err == nil || strings.Contains(err.Error(), "exists") {
		t.Fatalf("withdrawn finding exported: %v", err)
	}
}

// The findings of an exported file are in the team's order; an order that is
// not read fails the export.
func TestExportCLIOrder(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	r, _ := gitrepo.Open(dir)
	d := openDB(t, dir)
	st := store.New(r, config.Default(), d)
	a := gitrepo.Author{Name: "t", Email: "t@t"}
	st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a)
	st.CreateFinding("acme", "First", a)
	st.CreateFinding("acme", "Second", a)
	for _, id := range []string{"F-001", "F-002"} {
		if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", id, db.State{Status: "complete"}) }); err != nil {
			t.Fatal(err)
		}
	}
	export := func(name string) (string, int, error) {
		out := filepath.Join(t.TempDir(), name)
		code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme"}, io.Discard)
		b, _ := os.ReadFile(out)
		return string(b), code, err
	}
	writeOrder(t, dir, "findings: [F-002, F-001]\n")
	b, code, err := export("a.html")
	if second, first := strings.Index(b, "<h1>1 Second</h1>"), strings.Index(b, "<h1>2 First</h1>"); code != 0 || err != nil || second < 0 || first < second {
		t.Errorf("code %d err %v, F-002 as number 1 at %d, F-001 as number 2 at %d", code, err, second, first)
	}
	writeOrder(t, dir, "findings: F-002\n")
	if b, code, err := export("b.html"); code != 1 || err == nil || !strings.Contains(err.Error(), "report/order.yaml: findings is not a list") || b != "" {
		t.Errorf("a broken order: code %d err %v %q", code, err, b)
	}
}

func TestLintCommand(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	withTestRules(t, dir)
	r, _ := gitrepo.Open(dir)
	st := store.New(r, config.Default(), nil)
	a := gitrepo.Author{Name: "t", Email: "t@t"}
	st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a)
	st.CreateFinding("acme", "Bad title.", a)
	st.CreateFinding("acme", "Good title", a)

	var out bytes.Buffer
	code, err := cmdLint([]string{"--data", dir, "--fast"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if code != 1 || !strings.Contains(out.String(), "acme/F-001 error title-no-trailing-dot") || strings.Contains(out.String(), "F-002 error title") {
		t.Fatalf("code %d output:\n%s", code, out.String())
	}
	out.Reset()
	code, _ = cmdLint([]string{"--data", dir, "--fast", "acme/F-002-good-title"}, &out)
	if code != 0 || strings.Contains(out.String(), "F-001") {
		t.Fatalf("scoped lint code %d:\n%s", code, out.String())
	}
	// a broken rules file is reported once, before the findings, and also
	// when no finding is checked (backlog, M5)
	if err := os.WriteFile(filepath.Join(dir, ".yars", "rules", "broken.yaml"), []byte("rules: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code, err := cmdLint([]string{"--data", dir}, &out); code != 1 || err != nil || strings.Count(out.String(), "rules/broken.yaml") != 1 || !strings.HasPrefix(out.String(), "rules error rules/broken.yaml: ") {
		t.Errorf("a broken rules file: code %d err %v:\n%s", code, err, out.String())
	}
	empty := t.TempDir()
	if err := cmdInit([]string{empty}); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(empty, ".yars", "rules"), 0o755) // init writes no rules, so no folder
	os.WriteFile(filepath.Join(empty, ".yars", "rules", "broken.yaml"), []byte("rules: [\n"), 0o644)
	out.Reset()
	if code, err := cmdLint([]string{"--data", empty}, &out); code != 1 || err != nil || !strings.Contains(out.String(), "rules/broken.yaml") {
		t.Errorf("no findings: code %d err %v:\n%s", code, err, out.String())
	}
	os.Remove(filepath.Join(dir, ".yars", "rules", "broken.yaml"))
	// the finding in a scope is named as the website names it: its folder,
	// its ID or its number (backlog, M5)
	for _, scope := range []string{"acme/F-001", "acme/1", "acme/F-001-bad-title"} {
		out.Reset()
		if code, err := cmdLint([]string{"--data", dir, scope}, &out); code != 1 || err != nil || !strings.Contains(out.String(), "acme/F-001 error") || !strings.Contains(out.String(), "1 finding(s) checked") {
			t.Errorf("%s: code %d err %v:\n%s", scope, code, err, out.String())
		}
	}
	// flags go before the scope: anything after it is refused, never
	// ignored (backlog, M5)
	out.Reset()
	if code, err := cmdLint([]string{"--data", dir, "acme", "--all"}, &out); code != 2 || err == nil || !strings.Contains(err.Error(), `flags go before the scope; "--all" is after it`) {
		t.Errorf("a flag after the scope: code %d err %v", code, err)
	}
	// a scope that matches nothing is an error, not "0 checked" (backlog, M5)
	for _, scope := range []string{"acme/F-009-gone", "nope", "nope/F-001-bad-title"} {
		out.Reset()
		if code, err := cmdLint([]string{"--data", dir, scope}, &out); code != 2 || err == nil || !strings.Contains(err.Error(), "no finding matches "+scope) {
			t.Errorf("%s: code %d err %v", scope, code, err)
		}
	}
}
