package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/secret"
	"github.com/abno525/yars/internal/seed"
)

// serverIgnore is what .gitignore has to keep the server's own files
// (config.ServerFiles) out of git.
var serverIgnore = "# accounts, tokens, chat and workflow state stay on the server\n" + strings.Join(config.ServerFiles, "\n") + "\n"

// oldIgnoreComments are the comments earlier versions wrote over the same
// lines.
var oldIgnoreComments = []string{"# password hashes stay on the server", "# password hashes and API tokens stay on the server"}

// writeIgnore adds the server-only lines to .gitignore; it reports whether
// the file changed.
func writeIgnore(dir string) (bool, error) {
	gi := filepath.Join(dir, ".gitignore")
	b, _ := os.ReadFile(gi)
	next := string(b)
	// an older YARS's comment over the same lines gives way to the current one
	current, _, _ := strings.Cut(serverIgnore, "\n")
	for _, old := range oldIgnoreComments {
		if strings.Contains(next, old+"\n") && !strings.Contains(next, current+"\n") {
			next = strings.Replace(next, old+"\n", current+"\n", 1)
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(serverIgnore), "\n") {
		if !strings.Contains(next, l) {
			if next != "" && !strings.HasSuffix(next, "\n") {
				next += "\n"
			}
			next += l + "\n"
		}
	}
	if next == string(b) {
		return false, nil
	}
	return true, os.WriteFile(gi, []byte(next), 0o600)
}

// ensureIgnored makes sure server-only files are ignored and not tracked,
// so a clone never carries password hashes, tokens or the database (older
// repos committed users.yaml; their history still does — rewrite it if that
// matters).
func ensureIgnored(r *gitrepo.Repo) error {
	if changed, err := writeIgnore(r.Dir); err != nil {
		return err
	} else if changed {
		if err := r.Commit([]string{".gitignore"}, "ignore server-only files (accounts, tokens, database)", system); err != nil {
			return err
		}
	}
	if r.Tracked(".yars/users.yaml") {
		return r.Untrack(".yars/users.yaml", "stop tracking users.yaml (password hashes stay on the server)", system)
	}
	return nil
}

func cmdInit(args []string) error { return cmdInitOut(args, os.Stdout) }

// cmdInitOut sets up a data folder: yars init [--simple] <dir>. The
// workflow is chosen here and fixed after it.
func cmdInitOut(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	simple := fs.Bool("simple", false, "the simple workflow: draft → complete → reported, no roles or reviewers")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 && strings.HasPrefix(fs.Arg(1), "-") { // the flag package stops at the folder
		return fmt.Errorf("usage: yars init [--simple] <dir>: flags go before the folder; %q is after it", fs.Arg(1))
	}
	if fs.NArg() != 1 {
		return errUsage
	}
	// before the folder is made: git init -b fails on an old git with git's
	// own words, and a version that does not read stops nothing
	if _, err := checkGit(); err != nil {
		return err
	}
	if err := initDataMode(fs.Arg(0), *simple); err != nil {
		return err
	}
	if *simple {
		fmt.Fprintln(out, "initialised", fs.Arg(0), "(simple workflow)")
	} else {
		fmt.Fprintln(out, "initialised", fs.Arg(0))
	}
	return nil
}

// cmdSeed builds a fresh data directory with generated data (development
// and benchmarks): yars seed [--simple] --data <dir> [--engagements N]
// [--findings M] [--messages K]. Without the numbers it is small (2
// engagements of 20 findings, 50 messages). The accounts share one random
// password, printed once.
func cmdSeed(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	data := fs.String("data", "", "new data directory (must not exist or be empty)")
	o := seed.Options{}
	fs.IntVar(&o.Engagements, "engagements", 2, "engagements")
	fs.IntVar(&o.Findings, "findings", 20, "findings per engagement")
	fs.IntVar(&o.Messages, "messages", 50, "chat messages in all")
	fs.BoolVar(&o.Simple, "simple", false, "a data folder of the simple workflow (yars init --simple)")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *data == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: yars seed [--simple] --data <dir> [--engagements N] [--findings M] [--messages K]")
	}
	if ents, err := os.ReadDir(*data); err == nil && len(ents) > 0 {
		return fmt.Errorf("%s is not empty", *data)
	}
	if _, err := checkGit(); err != nil { // as yars init
		return err
	}
	start := time.Now()
	if err := initDataMode(*data, o.Simple); err != nil {
		return err
	}
	// the accounts get a random password, printed here once
	pw, err := seed.Fill(*data, o)
	if err != nil {
		return err
	}
	users := seed.Users
	if o.Simple {
		users = seed.SimpleUsers
	}
	var names []string
	for _, u := range users {
		names = append(names, u.Username)
	}
	fmt.Fprintf(out, "seeded %s: %d engagements × %d findings, %d messages in %s; users %s (password %s)\n",
		*data, o.Engagements, o.Findings, o.Messages, time.Since(start).Round(time.Millisecond), strings.Join(names, ", "), pw)
	return nil
}

// workflowSetting is the database setting yars init --simple writes, and a
// new database takes from config.yaml (dataDB) (config.WorkflowSimple; unset
// for the standard workflow): the workflow the data folder was set up with,
// which config.yaml's workflow key must keep.
const workflowSetting = "workflow"

// initData creates and initialises a data directory with the standard
// workflow (initDataMode).
func initData(dir string) error { return initDataMode(dir, false) }

// initDataMode creates and initialises a data directory: main repo, config,
// example exporters, database. It writes no rules: the owner adds the ones
// they want (Admin › Rules, or files in .yars/rules/). With simple it sets
// up the simple workflow: config.yaml's workflow key and the database's
// workflow setting. The standard workflow writes neither; it sets that a
// clone lists the account's own engagements only (db.HideEngagementsKey) and
// that an admin who is no director sees no others (db.AdminsSeeAllKey), which
// a data folder from before 1.1 has not. When it fails, for example because
// the project's own hook refuses the commit, it takes back what it wrote
// (initUndo).
func initDataMode(dir string, simple bool) (err error) {
	made := !exists(filepath.Join(dir, ".git"))
	r, err := gitrepo.Init(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(config.ConfigPath(dir)); err == nil {
		return fmt.Errorf("%s is already initialised", dir)
	}
	undo, err := beforeInit(r, made)
	if err != nil {
		return err
	}
	defer func() {
		if err == nil {
			return
		}
		if left := undo.takeBack(); left != nil {
			err = fmt.Errorf("%w; what yars init wrote is not all taken back: %w", err, left)
		}
	}()
	if err := refuseIgnored(dir); err != nil {
		return err
	}
	// folders 0700 and files 0600: the data is the service user's alone
	if err := os.MkdirAll(filepath.Join(dir, "engagements"), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(config.ConfigPath(dir)), 0o700); err != nil {
		return err
	}
	cfg := config.Default()
	if simple {
		cfg.Workflow = config.WorkflowSimple
	}
	b, _ := yaml.Marshal(cfg)
	files := map[string][]byte{
		config.ConfigPath(dir):                        b,
		filepath.Join(dir, "engagements", ".gitkeep"): nil,
	}
	for p, c := range files {
		if err := os.WriteFile(p, c, 0o600); err != nil {
			return err
		}
	}
	// a project that is made a data folder keeps its own lines
	if _, err := writeIgnore(dir); err != nil {
		return err
	}
	exDir := filepath.Join(dir, ".yars", "exporters")
	if err := os.MkdirAll(exDir, 0o700); err != nil {
		return err
	}
	for name, body := range exampleExporters {
		if err := os.WriteFile(filepath.Join(exDir, name), []byte(body), 0o600); err != nil {
			return err
		}
	}
	// the database (accounts, workflow state, chat) stays on the server only
	d, err := dataDB(dir)
	if err != nil {
		return err
	}
	// a clone lists the account's own engagements, and an admin who is no
	// director sees no others
	settings := [][2]string{{db.HideEngagementsKey, "on"}, {db.AdminsSeeAllKey, "off"}}
	if simple { // everyone sees every engagement
		settings = [][2]string{{workflowSetting, config.WorkflowSimple}}
	}
	for _, s := range settings {
		if err := d.SetSetting(s[0], s[1]); err != nil {
			d.Close()
			return err
		}
	}
	d.Close()
	// the key that encrypts personal and AI keys in the database (git-ignored)
	if err := secret.EnsureKey(dir); err != nil {
		return err
	}
	return r.Commit([]string{".yars/config.yaml", ".yars/exporters", ".gitignore", "engagements"}, "init", system)
}

// refuseIgnored refuses a project whose ignore rules match a file that
// initDataMode commits with its folder: git leaves such a file out, so the
// commit would fail, and git's own words do not say where the rule is.
func refuseIgnored(dir string) error {
	files := []string{"engagements/.gitkeep"}
	for name := range exampleExporters {
		files = append(files, ".yars/exporters/"+name)
	}
	slices.Sort(files)
	out, err := gitIn(dir, append([]string{"check-ignore", "--"}, files...)...)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return nil // it ignores none of them
	}
	if err != nil {
		return err
	}
	first, _, _ := strings.Cut(out, "\n")
	return fmt.Errorf("git ignores %s in %s, which yars init has to commit: take out the rule that git check-ignore -v %s shows, then run yars init again", first, dir, first)
}
