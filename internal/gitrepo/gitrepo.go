// Package gitrepo is a thin wrapper around the git CLI.
package gitrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Author struct {
	Name, Email string
	// Token is the number of the API token the commit is made through (0:
	// none); Commit names it in a trailer (ViaTrailer).
	Token int64
}

// env makes a the author and the committer of git's commit.
func (a Author) env() []string {
	return []string{
		"GIT_AUTHOR_NAME=" + a.Name, "GIT_AUTHOR_EMAIL=" + a.Email,
		"GIT_COMMITTER_NAME=" + a.Name, "GIT_COMMITTER_EMAIL=" + a.Email,
	}
}

// ViaKey is the key of the trailer that names the API token a commit was
// made through: "Via: token #12".
const ViaKey = "Via"

// ViaTrailer is the trailer line of token id.
func ViaTrailer(id int64) string { return ViaKey + ": " + ViaValue(id) }

// ViaValue is the trailer's value for token id: "token #12".
func ViaValue(id int64) string { return "token #" + strconv.FormatInt(id, 10) }

// ViaToken reads the token number back from the trailer values git wrote
// (%(trailers:key=Via,valueonly)), one a line: the last line, when it is
// "token #<digits>" exactly; 0 for anything else (a commit made by hand can
// carry any text there).
func ViaToken(values string) int64 {
	lines := strings.Split(strings.TrimSpace(values), "\n")
	n, ok := strings.CutPrefix(strings.TrimSpace(lines[len(lines)-1]), "token #")
	if !ok || n == "" || len(n) > 18 || strings.Trim(n, "0123456789") != "" {
		return 0
	}
	id, err := strconv.ParseInt(n, 10, 64)
	if err != nil {
		return 0
	}
	return id
}

// GitAuthor lets an Author act as a store actor (trusted, no role checks).
func (a Author) GitAuthor() Author { return a }

type Repo struct {
	Dir string
}

// Timeout bounds every git command run through Repo.run, Sizes, Objects,
// Blobs and Init (not the long-lived cat-file --batch processes, not git
// http-backend).
var Timeout = 2 * time.Minute

// waitDelay is how long a timed-out git has to end by itself before it is
// killed, and how long its output is still read: a process it started (a hook)
// may hold the pipes open after git has ended.
const waitDelay = time.Second

// FsckTimeout bounds Fsck, which reads every object of the repository.
var FsckTimeout = time.Hour

func (r *Repo) run(env []string, args ...string) (string, error) {
	return r.runWithin(Timeout, env, args...)
}

// runWithin is run with its own time limit.
func (r *Repo) runWithin(timeout time.Duration, env []string, args ...string) (string, error) {
	out, err := r.runIn(timeout, env, nil, args...)
	return string(out), err
}

// runIn is runWithin with something to read on stdin, and the output as
// bytes (a batch of blobs is not copied into a string and back). The hooks are
// the repository's own: the machine's (a global core.hooksPath) are for the
// commits of people.
func (r *Repo) runIn(timeout time.Duration, env []string, stdin io.Reader, args ...string) ([]byte, error) {
	return within(timeout, env, stdin, append([]string{"-C", r.Dir, "-c", "commit.gpgsign=false", "-c", "advice.addEmbeddedRepo=false", "-c", "core.hooksPath=.git/hooks"}, args...), args)
}

// within runs git with argv inside the time limit; an error names the
// command as named says it.
func within(timeout time.Duration, env []string, stdin io.Reader, argv, named []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", argv...)
	cmd.Cancel, cmd.WaitDelay = ended(cmd), waitDelay
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	spawned.Add(1)
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("git %s: timed out after %s", shown(named), timeout)
	} else {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" { // some commands say what is wrong on stdout (fsck)
			msg, _, _ = strings.Cut(strings.TrimSpace(stdout.String()), "\n")
		}
		err = fmt.Errorf("git %s: %w: %s", shown(named), err, msg)
	}
	if killed(cmd) {
		err = killedError{err}
	}
	return nil, err
}

// shown is a command line as an error names it: without -m and the commit
// message after it. The message holds what a person typed (an attachment's
// name, a section, a template), and the error is logged.
func shown(args []string) string {
	kept := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "-m" {
			i++
			continue
		}
		kept = append(kept, args[i])
	}
	return strings.Join(kept, " ")
}

// Open returns the repo whose work tree root is exactly dir.
func Open(dir string) (*Repo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	r := &Repo{Dir: abs}
	top, err := r.run(nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	gotTop, _ := filepath.EvalSymlinks(strings.TrimSpace(top))
	wantTop, _ := filepath.EvalSymlinks(abs)
	if gotTop != wantTop {
		return nil, fmt.Errorf("%s is not a git repository root", dir)
	}
	return r, nil
}

// RefFormatEnv is the environment entry that makes a git init write the
// files ref format.
const RefFormatEnv = "GIT_DEFAULT_REF_FORMAT=files"

// Init creates a repository in dir (branch main) if none exists, then opens it.
func Init(dir string) (*Repo, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); os.IsNotExist(err) {
		// refs as files, whatever init.defaultRefFormat says: ReadHead reads
		// them without git. (Not --ref-format: git before 2.45 has no such
		// option, and ignores the variable.)
		if _, err := within(Timeout, []string{RefFormatEnv}, nil, []string{"init", "-q", "-b", "main", dir}, []string{"init"}); err != nil {
			return nil, err
		}
	}
	return Open(dir)
}

// Commit stages paths (relative to the repo root) and commits them as a.
// A file (or nested repository) named here is added even when a .gitignore
// matches it; a plain directory is added as git does, without the files it
// ignores. A path that is gone and that git never had (neverHad) is left out,
// and when the others are as they were there is no commit.
func (r *Repo) Commit(paths []string, msg string, a Author) error {
	left, err := r.neverHad(paths)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		r.Unstage(left) // a commit that failed can have staged it
		paths = slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return slices.Contains(left, p) })
		if len(paths) == 0 {
			return nil
		}
	}
	var named, dirs []string
	for _, p := range paths {
		full := filepath.Join(r.Dir, p)
		if fi, err := os.Stat(full); err == nil && fi.IsDir() {
			if _, err := os.Stat(filepath.Join(full, ".git")); err != nil {
				dirs = append(dirs, p)
				continue
			}
		}
		named = append(named, p)
	}
	if len(named) > 0 {
		if _, err := r.write(nil, append([]string{"add", "-A", "-f", "--"}, named...)...); err != nil {
			return err
		}
	}
	if len(dirs) > 0 {
		if _, err := r.write(nil, append([]string{"add", "-A", "--"}, dirs...)...); err != nil {
			return err
		}
	}
	if len(left) > 0 {
		out, err := r.write(nil, append([]string{"status", "--porcelain", "--ignore-submodules=none", "--"}, paths...)...)
		if err != nil || out == "" {
			return err
		}
	}
	// --only: commit exactly these paths, never anything else staged.
	args := []string{"commit", "-q", "--only", "-m", msg}
	if a.Token > 0 {
		// a paragraph of its own after the message: git's trailer block
		args = append(args, "-m", ViaTrailer(a.Token))
	}
	_, err = r.write(a.env(), append(append(args, "--"), paths...)...)
	return err
}

// neverHad are those of paths that are gone from the work tree and that the last
// commit does not have either, as when a stop left a new file in no commit and
// somebody deletes it: git refuses to name one.
func (r *Repo) neverHad(paths []string) ([]string, error) {
	var gone, names []string // names: without a slash at the end, which asks for what is in a folder
	for _, p := range paths {
		if _, err := os.Lstat(filepath.Join(r.Dir, p)); errors.Is(err, fs.ErrNotExist) {
			gone, names = append(gone, p), append(names, path.Clean(p))
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	head, err := r.Head()
	if err != nil || head == "" {
		return gone, err
	}
	// -t: a folder is listed too when a file in it is asked for
	out, err := r.run(literal, append([]string{"ls-tree", "-t", "--name-only", "-z", head, "--"}, names...)...)
	if err != nil {
		return nil, err
	}
	has := strings.Split(out, "\x00")
	return slices.DeleteFunc(gone, func(p string) bool { return slices.Contains(has, path.Clean(p)) }), nil
}

// Gitlink returns the commit a submodule path points to at rev ("" when the
// path is not a gitlink there).
func (r *Repo) Gitlink(rev, p string) (string, error) {
	out, err := r.run(nil, "ls-tree", rev, "--", p)
	if err != nil {
		return "", err
	}
	f := strings.Fields(out)
	if len(f) >= 3 && f[0] == "160000" && f[1] == "commit" {
		return f[2], nil
	}
	return "", nil
}

// Fsck checks the repository's objects and refs (git fsck --no-dangling),
// within FsckTimeout.
func (r *Repo) Fsck() error {
	_, err := r.runWithin(FsckTimeout, nil, "fsck", "--no-dangling")
	return err
}

// SetConfig sets a repository-local git config value.
func (r *Repo) SetConfig(key, value string) error {
	_, err := r.run(nil, "config", key, value)
	return err
}

// UnsetConfig removes a repository-local git config value; one that is not set
// is no error.
func (r *Repo) UnsetConfig(key string) error {
	_, err := r.run(nil, "config", "--local", "--unset-all", key)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 5 { // git's code for "not there"
		return nil
	}
	return err
}

// GitDir returns the absolute path of the .git directory.
func (r *Repo) GitDir() (string, error) {
	out, err := r.run(nil, "rev-parse", "--absolute-git-dir")
	return strings.TrimSpace(out), err
}

// CurrentBranch returns the full ref HEAD points to (e.g. refs/heads/main).
func (r *Repo) CurrentBranch() (string, error) {
	out, err := r.run(nil, "symbolic-ref", "HEAD")
	return strings.TrimSpace(out), err
}

// Change is one entry of a tree diff.
type Change struct {
	Status byte // A, M, D, T (renames/copies are reported as D+A)
	Path   string
}

// ChangedFiles lists files that differ between two commits.
func (r *Repo) ChangedFiles(old, new string) ([]Change, error) {
	// --ignore-submodules=none: .gitmodules says ignore = all for every
	// engagement, which would hide a moved or removed pointer
	out, err := r.run(nil, "diff", "--no-renames", "--ignore-submodules=none", "--raw", "-z", old, new)
	if err != nil {
		return nil, err
	}
	f := strings.Split(strings.TrimSuffix(out, "\x00"), "\x00")
	var cs []Change
	for i := 0; i+1 < len(f); i += 2 {
		meta := strings.Fields(strings.TrimPrefix(f[i], ":"))
		if len(meta) < 5 {
			continue
		}
		cs = append(cs, Change{Status: meta[4][0], Path: f[i+1]})
	}
	return cs, nil
}

// CommitLine is one commit of the history: its hash and its parents.
type CommitLine struct {
	Hash    string
	Parents []string
}

// Commits lists the commits in old..new, parents before children.
func (r *Repo) Commits(old, new string) ([]CommitLine, error) {
	out, err := r.run(nil, "log", "--reverse", "--topo-order", "--format=%H %P", old+".."+new)
	if err != nil {
		return nil, err
	}
	var cs []CommitLine
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			cs = append(cs, CommitLine{Hash: f[0], Parents: f[1:]})
		}
	}
	return cs, nil
}

// Sizes returns the size in bytes of objects (ids, never paths) without
// reading them, in one git process; a missing one is -1.
func (r *Repo) Sizes(specs []string) ([]int64, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	stdout, err := r.runIn(Timeout, nil, strings.NewReader(strings.Join(specs, "\n")+"\n"), "cat-file", "--batch-check=%(objectsize)")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(stdout), "\n"), "\n")
	if len(lines) != len(specs) {
		return nil, fmt.Errorf("git cat-file: %d sizes for %d files", len(lines), len(specs))
	}
	out := make([]int64, len(specs))
	for i, l := range lines {
		n, err := strconv.ParseInt(strings.TrimSpace(l), 10, 64)
		if err != nil {
			n = -1 // "<spec> missing"
		}
		out[i] = n
	}
	return out, nil
}

// Object is a file at a revision: its blob id ("" when there is none) and
// its size in bytes.
type Object struct {
	ID   string
	Size int64
}

// Objects looks files at revisions up ("<rev>:<path>" each) without reading
// them, in one git process.
func (r *Repo) Objects(specs []string) ([]Object, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	stdout, err := r.runIn(Timeout, nil, strings.NewReader(strings.Join(specs, "\n")+"\n"), "cat-file", "--batch-check")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(stdout), "\n"), "\n")
	if len(lines) != len(specs) {
		return nil, fmt.Errorf("git cat-file: %d answers for %d files", len(lines), len(specs))
	}
	out := make([]Object, len(specs))
	for i, l := range lines {
		// "<id> blob <size>", or "<spec> missing" (a spec can hold spaces)
		f := strings.Fields(l)
		if len(f) != 3 || f[1] != "blob" || !IsCommitID(f[0]) {
			continue
		}
		if n, err := strconv.ParseInt(f[2], 10, 64); err == nil {
			out[i] = Object{ID: f[0], Size: n}
		}
	}
	return out, nil
}

// Tracked reports whether path is in the index.
func (r *Repo) Tracked(path string) bool {
	out, err := r.run(nil, "ls-files", "--", path)
	return err == nil && strings.TrimSpace(out) != ""
}

// Untrack removes path from the index (keeping the file) and commits.
func (r *Repo) Untrack(path, msg string, a Author) error {
	if _, err := r.write(nil, "rm", "-q", "--cached", "--", path); err != nil {
		return err
	}
	// commit just the staged removal (a pathspec would re-read the file from disk)
	_, err := r.write(a.env(), "commit", "-q", "-m", msg)
	return err
}

// ListTree returns the entry names directly under dir at rev.
func (r *Repo) ListTree(rev, dir string) ([]string, error) {
	out, err := r.run(nil, "ls-tree", "--name-only", "-z", rev, strings.TrimSuffix(dir, "/")+"/")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, p := range strings.Split(strings.TrimSuffix(out, "\x00"), "\x00") {
		if p != "" {
			names = append(names, path.Base(p))
		}
	}
	return names, nil
}

// Files returns the paths of all files below dir at rev, in its folders too.
func (r *Repo) Files(rev, dir string) ([]string, error) {
	out, err := r.run(nil, "ls-tree", "-r", "--name-only", "-z", rev, strings.TrimSuffix(dir, "/")+"/")
	if err != nil || out == "" {
		return nil, err
	}
	return strings.Split(strings.TrimSuffix(out, "\x00"), "\x00"), nil
}

// Show returns a file's content at a revision.
func (r *Repo) Show(rev, path string) ([]byte, error) {
	out, err := r.run(nil, "cat-file", "blob", rev+":"+path)
	return []byte(out), err
}

// LogEntry is one commit that touched a file, with the file's path in it
// (Paths: every file it touched under the logged path). Token is the API
// token its Via trailer names (0: none).
type LogEntry struct {
	Hash, Author, Subject, Path string
	Paths                       []string
	Time                        time.Time
	Token                       int64
}

// LogFollow lists the commits touching p (following renames), newest
// first: one git process. A commit comes before its parents whatever its
// date says (a clone's clock can be behind), so the last one made the file.
// revs says which commits, as git log takes them (none: HEAD's).
func (r *Repo) LogFollow(p string, revs ...string) ([]LogEntry, error) {
	args := append([]string{"log", "-z", "--date-order", "--follow", "--name-only", logFormat}, revs...)
	out, err := r.run(nil, append(args, "--", p)...)
	if err != nil {
		return nil, err
	}
	return parseLog(out), nil
}

// LogFile lists the commits that touched the file at p, newest first, on
// both sides of a merge (the merge itself not, as in LogFollow) and under
// that name only. revs: as LogFollow.
func (r *Repo) LogFile(p string, revs ...string) ([]LogEntry, error) {
	args := append([]string{"log", "-z", "--date-order", "--full-history", "--no-merges", "--name-only", logFormat}, revs...)
	out, err := r.run(nil, append(args, "--", p)...)
	if err != nil {
		return nil, err
	}
	return parseLog(out), nil
}

// LastDeletion is the newest commit up to rev that deleted a file matching
// one of globs (a rename is no deletion), with the file's path; nil when
// there is none.
func (r *Repo) LastDeletion(rev string, globs ...string) (*LogEntry, error) {
	args := []string{"log", "-1", "-z", "--date-order", "--full-history", "--find-renames", "--diff-filter=D", "--name-only", logFormat, rev, "--"}
	for _, g := range globs {
		args = append(args, ":(glob)"+g)
	}
	out, err := r.run(nil, args...)
	if err != nil {
		return nil, err
	}
	if es := parseLog(out); len(es) > 0 && es[0].Path != "" {
		return &es[0], nil
	}
	return nil, nil
}

// LogDir lists the commits touching files under dir, newest first, each
// with the files it touched there: one git process.
func (r *Repo) LogDir(dir string) ([]LogEntry, error) {
	out, err := r.run(nil, "log", "-z", "--name-only", logFormat, "--", dir)
	if err != nil {
		return nil, err
	}
	return parseLog(out), nil
}

// logFormat is a commit as LogFollow and LogDir ask for it: a NUL, then the
// hash, the time, the author's name, the subject and the values of its Via
// trailers (one a line), each ended by a NUL. A name and a subject can hold
// any other byte, and git writes file names as they are under -z.
const logFormat = "--format=%x00%H%x00%at%x00%an%x00%s%x00%(trailers:key=" + ViaKey + ",valueonly)%x00"

// parseLog reads git log -z --name-only with logFormat. Between NULs a
// commit is: an empty field (logFormat's first NUL), its five fields, an
// empty field (the NUL -z ends a commit with), then its file names, the
// first one after a line break. No file name is empty, so the empty field
// that starts the next commit ends the names.
func parseLog(out string) []LogEntry {
	var es []LogEntry
	tok := strings.Split(out, "\x00")
	for i := 0; i+6 < len(tok) && tok[i] == "" && tok[i+6] == ""; {
		e := LogEntry{Hash: tok[i+1], Author: tok[i+3], Subject: tok[i+4], Token: ViaToken(tok[i+5])}
		if sec, err := strconv.ParseInt(tok[i+2], 10, 64); err == nil {
			e.Time = time.Unix(sec, 0)
		}
		i += 7
		for first := true; i < len(tok) && tok[i] != ""; i, first = i+1, false {
			name := tok[i]
			if first {
				name = strings.TrimPrefix(name, "\n")
			}
			if name == "" {
				continue
			}
			if e.Path == "" {
				e.Path = name
			}
			e.Paths = append(e.Paths, name)
		}
		if !IsCommitID(e.Hash) {
			break // not what git writes: nothing after it can be trusted
		}
		es = append(es, e)
	}
	return es
}

// IsCommitID reports whether s has the form of a commit id: 40 hex digits
// (SHA-1) or 64 (SHA-256), lower case.
func IsCommitID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Blobs reads files at revisions ("<rev>:<path>" each) in one git process;
// a missing one is nil. A commit's hash gives the commit itself, its message
// last.
func (r *Repo) Blobs(specs []string) ([][]byte, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	out, err := r.runIn(Timeout, nil, strings.NewReader(strings.Join(specs, "\n")+"\n"), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	res := make([][]byte, 0, len(specs))
	for range specs {
		nl := bytes.IndexByte(out, '\n')
		if nl < 0 {
			return nil, fmt.Errorf("git cat-file: short output")
		}
		hdr := strings.Fields(string(out[:nl]))
		out = out[nl+1:]
		if len(hdr) != 3 {
			res = append(res, nil) // "<spec> missing"
			continue
		}
		n, err := strconv.Atoi(hdr[2])
		if err != nil || n+1 > len(out) {
			return nil, fmt.Errorf("git cat-file: bad header %q", hdr)
		}
		res = append(res, bytes.Clone(out[:n]))
		out = out[n+1:]
	}
	return res, nil
}

// Unstage removes paths from the index (best effort, used after a failed commit).
func (r *Repo) Unstage(paths []string) {
	r.write(nil, append([]string{"reset", "-q", "--"}, paths...)...)
}

// Ref returns the commit a ref points to ("" when it does not exist).
func (r *Repo) Ref(ref string) string {
	out, err := r.run(nil, "rev-parse", "-q", "--verify", "--end-of-options", ref)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// RestoreHead puts the index and work tree back to HEAD when they differ
// from it (tracked files only), e.g. after a save that was cut off before its
// commit. It reports whether anything was reset.
func (r *Repo) RestoreHead() (bool, error) {
	// status writes the index too, when only the times of files changed
	out, err := r.write(nil, "status", "--porcelain", "--untracked-files=no", "--ignore-submodules=all")
	if err != nil || strings.TrimSpace(out) == "" {
		return false, err
	}
	// no commit yet (a stop while the repository was made): there is no HEAD
	// to go back to, and the reset would fail
	if h, err := r.Head(); err != nil || h == "" {
		return false, err
	}
	if _, err := r.write(nil, "reset", "-q", "--hard", "HEAD"); err != nil {
		return false, err
	}
	return true, nil
}

// CleanUntracked removes what is under dir (relative to the root) and in no
// commit and not staged: files and folders, also ones an ignore rule
// matches (the account's own core.excludesFile, .git/info/exclude). It
// returns how many files it removed: an empty folder goes too and is not
// counted (git holds none, so a new engagement's findings folder is one).
// A nested repository is left alone, and so is a repository without a
// commit: nothing in it is committed, so nothing tells a leftover from the
// rest.
func (r *Repo) CleanUntracked(dir string) (int, error) {
	if h, err := r.Head(); err != nil || h == "" {
		return 0, err
	}
	// the files the clean is about to remove: untracked ones, ignored or
	// not. A nested repository is listed as a folder ("name/").
	out, err := r.run(nil, "ls-files", "--others", "-z", "--", dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, p := range strings.Split(out, "\x00") {
		if p != "" && !strings.HasSuffix(p, "/") {
			n++
		}
	}
	if _, err := r.run(nil, "clean", "-fdx", "--", dir); err != nil {
		return 0, err
	}
	return n, nil
}

// Head returns the current commit hash, or "" if there are no commits yet. A git
// that ended in another way, as one that was killed, is an error: what git has
// would be taken for what it never had.
func (r *Repo) Head() (string, error) {
	out, err := r.run(nil, "rev-parse", "-q", "--verify", "HEAD")
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 { // git's code for "no such commit"
		return "", nil
	}
	return strings.TrimSpace(out), err
}
