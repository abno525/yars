package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// newTimeout bounds the whole run of yars new: one small request, or a few.
var newTimeout = 30 * time.Second

// notReserved is the exit code of yars new when the server could not be
// asked, as notChecked is that of yars lint --staged.
const notReserved = notChecked

// maxAsks is how often a finding's number is asked for while the clone has a
// finding under each one that comes.
const maxAsks = 5

const newUsage = `usage: yars new [--data <engagement clone>] [--template <slug> [--host <host>] [--url <url>]] [--id F-014] "<title>" | yars new [--data <engagement clone>] --count 5`

// cmdNew makes the file of a new finding in an engagement clone, under a
// number the server reserves for the account whose login git saved, and
// prints its path. Nothing is staged or committed. With --count it reserves
// numbers only, with --id it asks no server. Exit code 1: refused, 2: wrong
// arguments or folder, 3: the server could not be asked.
func cmdNew(args []string, out io.Writer) (int, error) {
	fs := flag.NewFlagSet("new", flag.ContinueOnError)
	// never YARS_DATA or the folder of yars use: those are a server's
	data := fs.String("data", ".", "the engagement clone, or engagements/<id> of a main clone")
	slug := fs.String("template", "", "start from this template of the main clone (its file name in .yars/templates without .md)")
	host := fs.String("host", "", "with --template: the affected host, for {{host}}")
	link := fs.String("url", "", "with --template: the affected URL, for {{url}}")
	id := fs.String("id", "", "use this number, such as F-014, and do not ask the server")
	count := fs.Int("count", 0, fmt.Sprintf("only reserve this many numbers (1 to %d) and print them", store.MaxReserved))
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	only := flagGiven(fs, "count")
	switch {
	case only && (fs.NArg() != 0 || *id != "" || *slug != ""):
		return 2, fmt.Errorf("%s: --count makes no finding, so it takes no title, --id or --template", newUsage)
	case only && (*count < 1 || *count > store.MaxReserved):
		return 2, fmt.Errorf("--count must be 1 to %d", store.MaxReserved)
	case !only && fs.NArg() != 1:
		return 2, fmt.Errorf("%s: one title, in quotes, after the flags", newUsage)
	case !flagGiven(fs, "template") && (*host != "" || *link != ""):
		return 2, fmt.Errorf("%s: --host and --url fill a template's placeholders, so they need --template", newUsage)
	}
	ctx, cancel := askContext(newTimeout)
	defer cancel()
	root, err := engagementClone(ctx, *data)
	if err != nil {
		return 2, err
	}
	if only {
		got, err := reserveIn(ctx, root, *count)
		if err != nil {
			return newFailed(err, root, true)
		}
		for _, id := range got.IDs {
			fmt.Fprintln(out, id)
		}
		return 0, nil
	}
	// what is wrong with the arguments is said before a number is spent
	title := store.CleanTitle(fs.Arg(0))
	if err := store.CheckTitle(title); err != nil {
		return 2, err
	}
	build := finding.New
	if flagGiven(fs, "template") {
		from, err := cloneTemplate(root, *slug, title, store.TemplateFill{Host: *host, URL: *link})
		if err != nil {
			return 2, err
		}
		build = func(id, _, author string, _ []string) *finding.Finding {
			f, _ := from(id, author) // cloneTemplate has tried it
			return f
		}
	}
	taken, err := cloneNumbers(root)
	if err != nil {
		return 1, err
	}
	var got reservedNumbers
	if flagGiven(fs, "id") {
		n, ok := plainNum(*id)
		if !ok {
			return 2, fmt.Errorf("--id %q is not a finding number such as F-014", *id)
		}
		if taken[n] {
			return 1, fmt.Errorf("this clone has a finding with the number of %s already", *id)
		}
		if got, err = ownNumber(ctx, root, *id); err != nil {
			return 1, err
		}
	} else {
		var passed []string // reserved, but a finding made here offline has it
		for {
			if got, err = reserveIn(ctx, root, 1); err != nil {
				return newFailed(err, root, len(passed) == 0)
			}
			if n, _ := plainNum(got.IDs[0]); !taken[n] {
				break
			}
			if passed = append(passed, got.IDs[0]); len(passed) == maxAsks {
				return 1, fmt.Errorf("%s are reserved for you, and this clone has findings with these numbers already: push them, then run yars new again", strings.Join(passed, ", "))
			}
		}
	}
	path, err := writeFinding(root, build(got.IDs[0], title, got.Author, got.Sections))
	if err != nil {
		if *id == "" {
			err = fmt.Errorf("%s is reserved for you, but its file is not made: %w", got.IDs[0], err)
		}
		return 1, err
	}
	fmt.Fprintln(out, path)
	return 0, nil
}

// newFailed is the exit code and the line for a number the server did not
// give. nothing: none was reserved in this run before.
func newFailed(err error, root string, nothing bool) (int, error) {
	var no refusal
	var na *notAsked
	var maybe unsure
	what := "."
	switch {
	case errors.As(err, &maybe):
		what = "; a number may be reserved for you."
	case nothing:
		what = "; no number reserved."
	}
	switch {
	case errors.As(err, &no):
		return 1, err
	case errors.Is(err, errNoLogin):
		return notReserved, fmt.Errorf("%w and run yars new again", err)
	case errors.Is(err, errBadAnswer):
		return notReserved, fmt.Errorf("%w%s", err, what)
	case !errors.As(err, &na):
		return notReserved, err
	}
	return notReserved, fmt.Errorf("%w%s With a number of your own: yars new --id %s \"…\"", err, what, freeID(root))
}

// engagementClone is the root of the engagement clone that dir is in. The
// server's own data folder is refused: its commits are the server's.
func engagementClone(ctx context.Context, dir string) (string, error) {
	out, err := gitCmd(ctx, dir, "rev-parse", "--show-toplevel").Output()
	root := filepath.FromSlash(strings.TrimRight(string(out), "\r\n"))
	if err != nil || root == "" {
		root = dir
	}
	if m := mainOf(root); exists(db.Path(root)) || m != "" && exists(db.Path(m)) {
		return "", fmt.Errorf("%s is in the server's data folder, not a clone; run yars new in a clone", dir)
	}
	if err != nil || !oneEngagement(root) {
		return "", fmt.Errorf("%s is not an engagement's clone: run yars new in engagements/<id>", dir)
	}
	return root, nil
}

// mainOf is the folder of the main repository when root is engagements/<id>
// of one, else "".
func mainOf(root string) string {
	engs := filepath.Dir(root)
	if filepath.Base(engs) != "engagements" {
		return ""
	}
	return filepath.Dir(engs)
}

// inMainClone is mainOf for a clone with the settings.
func inMainClone(root string) (string, bool) {
	m := mainOf(root)
	return m, m != "" && exists(config.ConfigPath(m))
}

// cloneTemplate reads template slug of the main clone that root is in, in the
// version it is (store.TemplateSource), and gives what makes a finding from
// it, with title and fill. Its error covers a template no finding can be made
// from, and values it cannot be filled with.
func cloneTemplate(root, slug, title string, fill store.TemplateFill) (func(id, author string) (*finding.Finding, error), error) {
	m, ok := inMainClone(root)
	if !ok {
		return nil, errors.New("a template needs the clone of the main repository")
	}
	if !store.ValidSlug(slug) {
		return nil, fmt.Errorf("--template %q is not a template's name", slug)
	}
	r, err := gitrepo.Open(m)
	if err != nil {
		return nil, err
	}
	raw, commit, err := store.New(r, config.Default(), nil).TemplateSource(slug)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("this clone has no template %s", slug)
	}
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(root, "engagement.yaml"))
	if err != nil {
		return nil, err
	}
	e, err := store.ParseEngagement(b)
	if err != nil {
		return nil, fmt.Errorf("engagement.yaml: %w", err)
	}
	from := func(id, author string) (*finding.Finding, error) {
		return store.FromTemplate(raw, slug, commit, id, title, author, e, fill)
	}
	switch _, err = from("F-001", "x"); {
	case errors.Is(err, store.ErrInvalidValue): // of fill
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("template %s: %w", slug, err)
	}
	return from, nil
}

// cloneNumbers are the numbers of the findings in the clone.
func cloneNumbers(root string) (map[int]bool, error) {
	ents, err := os.ReadDir(filepath.Join(root, "findings"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	out := map[int]bool{}
	for _, e := range ents {
		if n, ok := store.FolderNum(e.Name()); ok {
			out[n] = true
		}
	}
	return out, nil
}

// freeID is the number after the clone's highest one, for a hint.
func freeID(root string) string {
	taken, _ := cloneNumbers(root)
	last := 0
	for n := range taken {
		last = max(last, n)
	}
	return fmt.Sprintf("F-%03d", last+1)
}

// reserveIn reserves the next n numbers for the engagement clone at root.
func reserveIn(ctx context.Context, root string, n int) (reservedNumbers, error) {
	srv, err := engServerOf(ctx, root)
	if err != nil {
		return reservedNumbers{}, err
	}
	return srv.reserve(ctx, n)
}

// ownNumber is what the server would answer for a number the person picked:
// the author is the name of the login git saved, the sections those of the
// main clone's config.yaml, or YARS's own.
func ownNumber(ctx context.Context, root, id string) (reservedNumbers, error) {
	srv, err := engLoginOf(ctx, root)
	if err != nil {
		return reservedNumbers{}, err
	}
	if !store.ValidID(srv.user) {
		return reservedNumbers{}, fmt.Errorf("the saved login for %s has no YARS username", srv.host)
	}
	cfg := config.Default()
	if m, ok := inMainClone(root); ok {
		if cfg, err = config.Load(m); err != nil {
			return reservedNumbers{}, err
		}
	}
	return reservedNumbers{IDs: []string{id}, Author: srv.user, Sections: cfg.Sections}, nil
}

// writeFinding writes f in a folder of its own and returns the file's path.
// The clone keeps the user's umask, as with git; a link in it leads nowhere
// outside.
func writeFinding(root string, f *finding.Finding) (string, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer r.Close()
	if err := r.MkdirAll("findings", 0o777); err != nil {
		return "", err
	}
	dir := filepath.Join("findings", f.Meta.ID+"-"+store.Slug(f.Meta.Title))
	if err := r.Mkdir(dir, 0o777); err != nil {
		return "", err
	}
	file := filepath.Join(dir, "finding.md")
	if err := r.WriteFile(file, f.Bytes(), 0o666); err != nil {
		r.RemoveAll(dir)
		return "", err
	}
	return filepath.Join(root, file), nil
}
