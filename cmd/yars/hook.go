package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/policy"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// hookCmd is the command line the git pre-receive hook execs.
func hookCmd(bin, dataDir string) string {
	abs, _ := filepath.Abs(dataDir)
	return shellQuote(bin) + " hook pre-receive --data " + shellQuote(abs)
}

// engOfGitDir returns the engagement whose repository gitDir belongs to
// (<data>/engagements/<id>/.git), or "" for the main repo.
func engOfGitDir(dataDir, gitDir string) string {
	if gitDir == "" {
		return ""
	}
	// compare physical paths: git gives the hook a symlink-free GIT_DIR
	if p, err := filepath.EvalSymlinks(dataDir); err == nil {
		dataDir = p
	}
	if p, err := filepath.EvalSymlinks(gitDir); err == nil {
		gitDir = p
	}
	rel, err := filepath.Rel(filepath.Join(dataDir, "engagements"), gitDir)
	if err != nil {
		return ""
	}
	seg := strings.Split(filepath.ToSlash(rel), "/")
	if len(seg) == 2 && seg[1] == ".git" && store.ValidID(seg[0]) {
		return seg[0]
	}
	return ""
}

// cmdHook implements "yars hook pre-receive": reads "<old> <new> <ref>"
// lines from git, checks them against the server's rules and prints one
// "yars: <problem>" line per rejection reason. Exit 1 rejects the push.
func cmdHook(args []string, in io.Reader, errOut io.Writer) int {
	if len(args) == 0 || args[0] != "pre-receive" {
		fmt.Fprintln(errOut, "yars: "+hookUsage)
		return 2
	}
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	data := fs.String("data", ".", "data repo")
	engFlag := fs.String("eng", "", "the engagement whose repository is pushed (set in its hook)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	// git runs hooks with a possibly relative GIT_DIR; our git calls use -C.
	if gd := os.Getenv("GIT_DIR"); gd != "" && !filepath.IsAbs(gd) {
		if abs, err := filepath.Abs(gd); err == nil {
			os.Setenv("GIT_DIR", abs)
		}
	}
	fail := func(msg string) int {
		fmt.Fprintln(errOut, "yars: "+msg)
		return 1
	}
	user := os.Getenv("REMOTE_USER")
	if user == "" {
		return fail("pushes must go through the YARS server (no authenticated user)")
	}
	r, err := gitrepo.Open(*data)
	if err != nil {
		return fail(err.Error())
	}
	// a config that does not load leaves only its repair open (ConfigErr)
	cfg, cfgErr := config.Load(r.Dir)
	if cfgErr != nil {
		cfg = config.Default()
	}
	d, err := dataDB(r.Dir)
	if err != nil {
		return fail(err.Error())
	}
	defer d.Close()
	// the workflow is the one yars init set up, as the database records it:
	// the running server keeps it (store.applyConfig), whatever config.yaml
	// says now (broken, so the defaults, or changed by a hand edit), and a
	// push is held to it
	simple, err := simpleData(d)
	if err != nil {
		return fail(err.Error())
	}
	cfg.Workflow = ""
	if simple {
		cfg.Workflow = config.WorkflowSimple
	}
	users, err := d.Users()
	if err != nil {
		return fail(err.Error())
	}
	// every line is "<old> <new> <ref>": anything else, or input that cannot
	// be read whole, refuses the push (a skipped line's update would land
	// unchecked)
	var ups []policy.Update
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || !gitrepo.IsCommitID(f[0]) || !gitrepo.IsCommitID(f[1]) {
			return fail(fmt.Sprintf("unreadable hook input %.80q; push refused", sc.Text()))
		}
		ups = append(ups, policy.Update{Old: f[0], New: f[1], Ref: f[2]})
	}
	if err := sc.Err(); err != nil {
		return fail("unreadable hook input (" + err.Error() + "); push refused")
	}
	// which repository is being pushed to: the main repo or engagements/<id>
	c := &policy.Checker{Repo: r, Cfg: cfg, Users: users, DB: d, ConfigErr: cfgErr}
	c.Token = policy.TokenFromEnv(os.LookupEnv(policy.TokenScopesEnv))
	// brands are the main repo's, also for a push to an engagement's
	c.Brand = func(id string) error {
		_, err := export.OpenBrand(export.BrandsDir(r.Dir), id)
		return err
	}
	eng := *engFlag
	if eng == "" {
		eng = engOfGitDir(r.Dir, os.Getenv("GIT_DIR"))
	}
	if eng != "" && !store.ValidID(eng) {
		return fail("bad engagement " + eng)
	}
	if eng != "" {
		er, err := gitrepo.Open(filepath.Join(r.Dir, "engagements", eng))
		if err != nil {
			return fail(err.Error())
		}
		c.Repo, c.Eng = er, eng
		// the server holds the engagement's lock during its push, so no purge
		// comes between this answer and the commit
		c.Evidence = func(p store.Pointer) bool { return store.EvidenceHeld(r.Dir, eng, p) }
	}
	// the server's own rules, as the Check button runs them (AI rules
	// excepted: they wait on the provider for up to a minute and a half)
	re := rules.NewEngine(rules.DirFor(r.Dir), cfg)
	re.Runner = pushRunner{re.Runner}
	c.Linter = re
	ps := c.Check(user, ups)
	for _, n := range c.Notes {
		fmt.Fprintln(errOut, "yars: "+n)
	}
	for _, p := range ps {
		fmt.Fprintln(errOut, "yars: "+p)
	}
	if len(ps) > 0 {
		return 1
	}
	// a director's edit keeps an approved finding approved: the server
	// moves the approval once the push lands (store.ReceivePush)
	return 0
}

// pushRunner runs script rules on a push as the Check button does, and
// reports AI rules as not run.
type pushRunner struct{ rules.SlowRunner }

func (p pushRunner) AI(_ context.Context, r rules.Rule, _, _ string) []rules.Violation {
	return []rules.Violation{{Rule: r.ID, Level: "warning", Target: "ai", Message: "AI rules run with Check on the finding page, not on push"}}
}
