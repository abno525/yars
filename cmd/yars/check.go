package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

// dataOwner is the account (uid) that owns a folder, and whether it could be
// told (tests give their own).
var dataOwner = ownerOf

// cmdCheck checks a data folder without starting a server and without
// changing anything:
//
//	yars check --data <dir>
//
// It checks git, config.yaml (as a start loads it, and the names of the
// appendices, which a start takes as they are), what still needs yars
// migrate, the database (integrity_check, its schema against this build,
// the workflow config.yaml names, the files of the issued reports), every
// repository (git fsck), the rules, the destinations, the brands with their
// languages and the engagements that name one, the engagements and their
// overall risk, their findings, and the order of the findings and the targets
// of their reports. It prints one line per problem, then a summary, and exits 0 without
// a problem, 1 with one, 2 on a usage mistake or when it cannot check (no data
// folder, or one of another account).
//
// It works beside a running server and takes no lock: the database is
// opened read-only (db.OpenReadOnly), git fsck and the reads of the files
// take no lock a save waits for, and nothing is written.
func cmdCheck(args []string, out io.Writer) (int, error) {
	f := flag.NewFlagSet("check", flag.ContinueOnError)
	data := dataFlag(f)
	f.SetOutput(out)
	if err := f.Parse(args); err != nil {
		return 2, err
	}
	if f.NArg() != 0 {
		return 2, fmt.Errorf("usage: yars check --data <dir>")
	}
	dir, _, err := resolveData(f, *data)
	if err != nil {
		return 2, err
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if _, err := os.Stat(config.ConfigPath(dir)); err != nil {
		return 2, fmt.Errorf("%s is not a YARS data folder (no .yars/config.yaml)", dir)
	}
	// as another account (root) SQLite could leave files the server cannot
	// open, and git refuses the repositories (dubious ownership)
	if uid, ok := dataOwner(dir); ok && uid != os.Getuid() {
		return 2, fmt.Errorf("%s belongs to another account (uid %d): run yars check as that account", dir, uid)
	}
	c := &checker{dir: dir, out: out}
	c.all()
	if c.problems == 0 {
		fmt.Fprintln(out, "yars check: no problems")
		return 0, nil
	}
	word := "problems"
	if c.problems == 1 {
		word = "problem"
	}
	fmt.Fprintf(out, "yars check: %d %s\n", c.problems, word)
	return 1, nil
}

// checker writes the lines of one yars check.
type checker struct {
	dir      string
	out      io.Writer
	problems int
}

// problem writes one problem: what it is about, and what is wrong. Each
// line goes through safeLine: a rule's message, config.yaml and git's words
// hold text a person wrote.
func (c *checker) problem(about, what string) {
	c.problems++
	fmt.Fprintf(c.out, "%s: %s\n", about, safeLine(strings.TrimSpace(what)))
}

// note writes a line that is no problem.
func (c *checker) note(what string) { fmt.Fprintf(c.out, "note: %s\n", safeLine(what)) }

func (c *checker) all() {
	if unread, err := checkGit(); err != nil {
		c.problem("git", err.Error())
	} else if unread {
		c.note("the version of git does not read (YARS needs git " + gitrepo.MinVersion() + " or later)")
	}
	cfg, err := config.Load(c.dir)
	cfgOK := err == nil
	if !cfgOK {
		c.problem("config", err.Error())
	} else if err := store.CheckAppendices(cfg); err != nil {
		c.problem("config", err.Error())
	}
	if items := legacyItems(c.dir); len(items) > 0 {
		c.problem("data folder", runMigrate+strings.Join(items, ", "))
	}
	c.database(cfg, cfgOK)
	c.repositories()
	set := rules.Load(rules.DirFor(c.dir))
	if cfgOK { // the targets against the configured names, as the server reads them
		set = rules.NewEngine(rules.DirFor(c.dir), cfg).Rules()
	}
	for _, p := range set.Problems {
		c.problem("rules", p.Message)
	}
	_, errs := export.Load(filepath.Join(c.dir, ".yars", "exporters"))
	for _, err := range errs {
		c.problem("destinations", err.Error())
	}
	c.brands()
	if cfgOK {
		c.risks(cfg)
	}
	c.findings()
	c.orders()
}

// findings checks that every engagement.yaml and every finding.md can be read:
// the lists leave out one that cannot, the checks after this one too, and a
// report that would lack a finding is refused. A line has the ID and the reason
// as the service log has them, no text of the file: what a timer runs ends up
// in a mail or a log.
func (c *checker) findings() {
	r, err := gitrepo.Open(c.dir)
	if err != nil {
		return // a problem of repositories already, as the next one
	}
	st := store.New(r, config.Default(), nil)
	ids, err := st.EngagementIDs()
	if err != nil {
		return
	}
	for _, id := range ids {
		about := "engagement " + id
		unread := func(what string, err error) {
			if err != nil && !errors.Is(err, store.ErrNotFound) { // that is one deleted beside this check
				c.problem(about, what+" cannot be read: "+strings.TrimPrefix(unreadReason(err), about+": "))
			}
		}
		if _, err := st.Engagement(id); err != nil {
			unread("engagement.yaml", err)
			// a new engagement gets the file first and its repository then
			if errors.Is(err, store.ErrNotFound) && ownRepo(c.dir, id) {
				c.problem(about, "engagement.yaml is missing")
			}
			continue // the store does not open its findings
		}
		dirs, err := st.FindingDirs(id)
		unread("the folder of the findings", err)
		for _, d := range dirs {
			what := store.LogID(d)
			if what == "?" { // its name can be a title
				what = "a finding whose folder has no ID"
			}
			_, err := st.Finding(id, d)
			unread(what, err)
		}
	}
}

// unreadReason is why a file cannot be read, on one line, without the folder
// of the finding and without the text of the file.
func unreadReason(err error) string {
	var bad *store.UnreadableError
	var file *fs.PathError
	switch {
	case errors.As(err, &bad):
		err = bad.Err
	case errors.As(err, &file):
		err = file.Err
	}
	// yaml puts each of its reasons on a line of its own
	return strings.Join(strings.Fields(logs.Scrub(err.Error())), " ")
}

// brands checks the brand files, their languages, and that the brand an
// engagement names opens: its reports are refused otherwise.
func (c *checker) brands() {
	dir := export.BrandsDir(c.dir)
	brands, errs := export.LoadBrands(dir)
	for _, err := range errs {
		c.problem("brands", err.Error())
	}
	for _, b := range brands { // of a logo only the header is read till here
		if b.Logo == nil {
			continue
		}
		if err := export.CheckLogo(b.Logo); err != nil {
			c.problem("brands", b.ID+".png: "+err.Error())
		}
	}
	c.languages(brands)
	r, err := gitrepo.Open(c.dir)
	if err != nil {
		return // a problem of repositories already, as the next one
	}
	engs, err := store.New(r, config.Default(), nil).ListEngagements()
	if err != nil {
		return
	}
	for _, e := range engs {
		if e.Brand == "" { // a "default" that does not open is said above
			continue
		}
		if _, err := export.OpenBrand(dir, e.Brand); err != nil {
			c.problem("engagement "+e.ID, err.Error())
		}
	}
}

// languages checks the language files, and that each brand's is there. The
// words that one in use does not have are a note: a report prints them in
// English.
func (c *checker) languages(brands []export.Brand) {
	dir := export.LanguagesDir(c.dir)
	langs, errs := export.LoadLanguages(dir)
	for _, err := range errs {
		c.problem("languages", err.Error())
	}
	used := map[string]bool{}
	for _, b := range brands {
		if b.Language == "" {
			continue
		}
		used[b.Language] = true
		if _, err := os.Stat(filepath.Join(dir, b.Language+".yaml")); errors.Is(err, fs.ErrNotExist) {
			c.problem("brands", b.ID+".yaml: language: there is no .yars/languages/"+b.Language+".yaml")
		}
	}
	for _, l := range langs {
		missing := l.Words.Missing()
		if !used[l.Code] || len(missing) == 0 {
			continue
		}
		var names []string
		for _, k := range missing[:min(len(missing), 5)] {
			names = append(names, string(k))
		}
		words, more := "words are", ""
		if len(missing) == 1 {
			words = "word is"
		}
		if n := len(missing) - len(names); n > 0 {
			more = fmt.Sprintf(" (+%d more)", n)
		}
		c.note(fmt.Sprintf("language %s: %d %s missing: %s%s", l.Code, len(missing), words, strings.Join(names, ", "), more))
	}
}

// risks checks that the overall risk of an engagement is a configured
// severity: its reports print none otherwise.
func (c *checker) risks(cfg config.Config) {
	r, err := gitrepo.Open(c.dir)
	if err != nil {
		return // a problem of repositories already, as the next one
	}
	engs, err := store.New(r, cfg, nil).ListEngagements()
	if err != nil {
		return
	}
	for _, e := range engs {
		if store.RiskProblem(cfg, nil, e) != "" {
			c.problem("engagement "+e.ID, fmt.Sprintf("risk %q is no severity", e.Risk))
		}
	}
}

// orders checks that the order of the findings in an engagement's report, its
// targets and its test coverage can be read: the report is not issued
// otherwise. An ID without a finding is no problem, every report skips it.
func (c *checker) orders() {
	r, err := gitrepo.Open(c.dir)
	if err != nil {
		return // a problem of repositories already, as the next one
	}
	st := store.New(r, config.Default(), nil)
	engs, err := st.ListEngagements()
	if err != nil {
		return
	}
	for _, e := range engs {
		if _, _, err := st.ReportOrder(e.ID); err != nil {
			c.problem("engagement "+e.ID, "report/order.yaml: "+err.Error())
		}
		if _, err := st.Scope(e.ID); err != nil {
			c.problem("engagement "+e.ID, store.Refusal(err))
		}
		if _, err := st.Coverage(e.ID); err != nil {
			c.problem("engagement "+e.ID, store.Refusal(err))
		}
	}
}

// database checks the database's pages, its schema against this build, the
// workflow config.yaml names (when it loaded) and the issued reports. A
// database that another process opened while it was read (its size, its time
// or its log changed; db.OpenReadOnly) may have been read half written: what
// was found is then a note to run the check again, never a problem.
func (c *checker) database(cfg config.Config, cfgOK bool) {
	path := db.Path(c.dir)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		if err := refuseClone(c.dir); err != nil {
			c.problem("database", err.Error())
			return
		}
		c.problem("database", noDatabase)
		return
	}
	before := dbState(path)
	found, notes := databaseFindings(c.dir, cfg, cfgOK)
	if len(found) > 0 && dbState(path) != before {
		c.note("the database changed while it was read: run yars check again")
		return
	}
	for _, n := range notes {
		c.note(n)
	}
	for _, f := range found {
		c.problem("database", f)
	}
}

// dbState is the database file's size and time and whether its log is there.
func dbState(path string) string {
	s := func(p string) string {
		info, err := os.Stat(p)
		if err != nil {
			return "-"
		}
		return fmt.Sprint(info.Size(), info.ModTime().UnixNano())
	}
	return s(path) + " " + s(path+"-wal")
}

// databaseFindings opens the data folder's database read-only and returns its
// problems and its notes. The files of the issued reports are held against it
// here, so one that is issued or removed meanwhile is a changed database.
func databaseFindings(dir string, cfg config.Config, cfgOK bool) (problems, notes []string) {
	d, err := db.OpenReadOnly(db.Path(dir))
	if err != nil {
		return []string{err.Error()}, nil
	}
	defer d.Close()
	res, err := d.Integrity()
	switch {
	case err != nil:
		return []string{"integrity_check: " + err.Error()}, nil
	case res != "ok":
		first, _, _ := strings.Cut(res, "\n")
		return []string{"integrity_check: " + first}, nil
	}
	v, pending, err := d.SchemaCheck()
	switch {
	case err != nil:
		return []string{err.Error()}, nil
	case pending == 1:
		notes = append(notes, fmt.Sprintf("database schema %d; the next start runs 1 migration", v))
	case pending > 1:
		notes = append(notes, fmt.Sprintf("database schema %d; the next start runs %d migrations", v, pending))
	}
	if cfgOK {
		if err := checkWorkflow(cfg, d); err != nil {
			problems = append(problems, err.Error())
		}
	}
	issued, err := store.CheckIssued(dir, d)
	if err != nil {
		issued = []string{err.Error()}
	}
	return append(problems, issued...), notes
}

// repositories runs git fsck on the main repository and on each engagement
// folder, which must be a repository of its own.
func (c *checker) repositories() {
	if r, err := gitrepo.Open(c.dir); err != nil {
		c.problem("git", err.Error())
	} else if err := r.Fsck(); err != nil {
		c.problem("git", err.Error())
	}
	ents, err := os.ReadDir(filepath.Join(c.dir, "engagements"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.problem("git engagements", err.Error())
		return
	}
	for _, e := range ents {
		// a folder that is no repository of its own is a line of legacyItems
		if !e.IsDir() || !store.ValidID(e.Name()) || !ownRepo(c.dir, e.Name()) {
			continue
		}
		about := "git engagements/" + e.Name()
		r, err := gitrepo.Open(filepath.Join(c.dir, "engagements", e.Name()))
		if err != nil {
			c.problem(about, err.Error())
			continue
		}
		if err := r.Fsck(); err != nil {
			c.problem(about, err.Error())
		}
	}
}
