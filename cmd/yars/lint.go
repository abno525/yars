package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/secret"
	"github.com/abno525/yars/internal/store"
)

// cmdLint checks findings against the style rules. Exit code 1 when any
// error-level violation is found. With --staged it asks the clone's server
// to check the findings staged for a commit instead (the pre-commit hook);
// the exit code is then notChecked (3) when the server could not be asked,
// and always 0 with --warn-only.
func cmdLint(args []string, out io.Writer) (int, error) {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	data := dataFlag(fs)
	fs.Bool("fast", true, "only regex and built-in rules (the default)")
	all := fs.Bool("all", false, "also run script and AI rules (runs code from the repo and sends text to the AI provider); with --staged: ask the server for them")
	staged := fs.Bool("staged", false, "ask the server to check the findings staged in the engagement clone in the current folder (or --data)")
	warnOnly := fs.Bool("warn-only", false, "with --staged: always exit 0")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if fs.NArg() > 1 { // the flag package stops at the scope: never ignore what follows
		if strings.HasPrefix(fs.Arg(1), "-") {
			return 2, fmt.Errorf("usage: yars lint [flags] [<engagement>[/<finding>]]: flags go before the scope; %q is after it", fs.Arg(1))
		}
		return 2, fmt.Errorf("usage: yars lint [flags] [<engagement>[/<finding>]]: one scope only; %q is a second", fs.Arg(1))
	}
	if *staged && fs.NArg() > 0 {
		return 2, fmt.Errorf("usage: yars lint --staged [--warn-only]: it checks what is staged, so it takes no scope (%q)", fs.Arg(0))
	}
	if *staged {
		dir := *data
		if dir == "" {
			dir = "."
		}
		ctx, cancel := askContext(lintTimeout)
		defer cancel()
		errs, _, checked, err := lintStagedChecked(ctx, dir, out, *warnOnly, *all)
		switch {
		case *warnOnly:
			if err != nil {
				fmt.Fprintln(out, "yars:", err)
			}
			return 0, nil
		case err != nil:
			return 2, err
		case !checked:
			return notChecked, nil
		case errs > 0:
			return 1, nil
		}
		return 0, nil
	}
	r, err := openData(fs, *data)
	if err != nil {
		return 2, err
	}
	cfg, err := config.Load(r.Dir)
	if err != nil {
		return 2, err
	}
	d, err := existingDB(r.Dir)
	if err != nil {
		return 2, err
	}
	if d != nil {
		defer d.Close()
	}
	st := store.New(r, cfg, d)
	st.Logger = termLogger()
	eng := rules.NewEngine(rules.DirFor(r.Dir), cfg)
	eng.SetLogger(st.Logger)
	if rn, ok := eng.Runner.(*rules.Runner); ok && d != nil {
		// on the data folder the AI rules use what Admin › AI saved, as the
		// server does (a clone has no database: config.yaml alone). The key
		// is read with the folder's key file only when there is one: this
		// command makes none.
		rn.Stored = func() (config.AIConfig, string) {
			return d.AIStored(func() (*secret.Box, error) {
				if _, err := os.Stat(secret.KeyPath(r.Dir)); err != nil {
					return nil, err
				}
				return secret.Open(r.Dir)
			})
		}
	}
	kinds := rules.Fast
	if *all {
		kinds = rules.All
	}
	scopeEng, scopeDir, _ := strings.Cut(fs.Arg(0), "/")
	engs, err := st.ListEngagements()
	if err != nil {
		return 2, err
	}
	code, checked, matched := 0, 0, false
	// the rules' own load problems once, before the findings (each finding's
	// result repeats them: skipped below; a rule that fails to run on a
	// finding is that finding's)
	problems := eng.Rules().Problems
	for _, p := range problems {
		fmt.Fprintf(out, "rules %s %s: %s\n", p.Level, p.Rule, p.Message)
		if p.Level == "error" {
			code = 1
		}
	}
	ctx, done := untilStopped()
	defer done()
	for _, e := range engs {
		if scopeEng != "" && e.ID != scopeEng {
			continue
		}
		var refs []store.FindingRef
		if scopeDir != "" {
			// named as the website names it: folder, ID or number
			ref, err := st.Finding(e.ID, scopeDir)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return 2, err
			}
			if err == nil {
				refs, matched = append(refs, ref), true
			}
		} else if refs, err = st.ListFindings(e.ID); err != nil {
			return 2, err
		} else {
			matched = true // the engagement, even with no findings yet
		}
		for _, ref := range refs {
			checked++
			// what was dismissed on the finding page is left out, as in the
			// server's answer to the pre-commit check (a clone has no
			// database and no dismissals)
			var dismissed map[string]db.Dismissal
			if d != nil {
				if dismissed, err = st.Dismissals(e.ID, ref.F.Meta.ID); err != nil {
					return 2, err
				}
			}
			found := eng.Lint(ctx, ref.F, kinds)
			if ctx.Err() != nil { // what was running failed for that alone
				return 2, errStopped
			}
			for _, v := range found {
				if v.Target == "rules" && slices.Contains(problems, v) {
					continue // printed once above
				}
				// a dismissal covers the matches its row had, as on the website
				if _, ok := db.Covering(dismissed, v.Rule, v.Target, v.Quote, v.Matches()); ok {
					continue
				}
				line := fmt.Sprintf("%s/%s %s %s: %s", e.ID, ref.F.Meta.ID, v.Level, v.Rule, v.Message)
				if v.Quote != "" {
					line += fmt.Sprintf(" (%q)", v.Quote)
				}
				fmt.Fprintln(out, line+" ["+v.Target+"]")
				if v.Level == "error" {
					code = 1
				}
			}
		}
	}
	if !matched && fs.Arg(0) != "" {
		return 2, fmt.Errorf("no finding matches %s", fs.Arg(0))
	}
	fmt.Fprintf(out, "%d finding(s) checked\n", checked)
	return code, nil
}
