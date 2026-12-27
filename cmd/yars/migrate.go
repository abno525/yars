package main

import (
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

const chatUnion = "chat.jsonl merge=union"

// findingDirs lists engagements/<eng>/findings/<dir> folders (repo-relative).
func findingDirs(dir string) [][2]string {
	var out [][2]string
	engs, _ := os.ReadDir(filepath.Join(dir, "engagements"))
	for _, e := range engs {
		if !e.IsDir() || !store.ValidID(e.Name()) {
			continue
		}
		fds, _ := os.ReadDir(filepath.Join(dir, "engagements", e.Name(), "findings"))
		for _, f := range fds {
			if f.IsDir() && store.ValidID(f.Name()) {
				out = append(out, [2]string{e.Name(), f.Name()})
			}
		}
	}
	return out
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// legacyItems lists what in dir still uses the layout from before the
// database (empty = nothing to migrate).
func legacyItems(dir string) []string {
	var items []string
	for _, f := range []string{"users.yaml", "tokens.yaml"} {
		if exists(filepath.Join(dir, ".yars", f)) {
			items = append(items, ".yars/"+f)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ".gitattributes")); strings.Contains(string(b), chatUnion) {
		items = append(items, ".gitattributes (chat merge rule)")
	}
	for _, id := range unsplit(dir) {
		if !ownRepo(dir, id) {
			items = append(items, "engagements/"+id+" (not its own repository yet)")
		} else {
			items = append(items, "engagements/"+id+" (not registered in the main repository)")
		}
	}
	for _, fd := range findingDirs(dir) {
		base := path.Join("engagements", fd[0], "findings", fd[1])
		if exists(filepath.Join(dir, base, "chat.jsonl")) {
			items = append(items, base+"/chat.jsonl")
		}
		if b, err := os.ReadFile(filepath.Join(dir, base, "finding.md")); err == nil {
			if f, err := finding.Parse(b); err == nil {
				if _, ok := f.Legacy(); ok {
					items = append(items, base+"/finding.md (workflow state)")
				}
			}
		}
	}
	return items
}

// unsplit lists the engagement folders that are no repository of their own
// yet, or are not recorded in the main one. The empty one of a deleted
// engagement is not among them.
func unsplit(dir string) []string {
	var ids []string
	gone := sync.OnceValue(func() map[string]bool { return deletions(dir) })
	ents, _ := os.ReadDir(filepath.Join(dir, "engagements"))
	for _, e := range ents {
		if id := e.Name(); e.IsDir() && store.ValidID(id) && (!ownRepo(dir, id) || !registered(dir, id)) && !emptyOfDeleted(dir, id, gone) {
			ids = append(ids, id)
		}
	}
	return ids
}

// deletions are the engagements whose deletion a stop may have cut off
// (store.FinishDeletes): the ones set aside, and the ones the database has a
// record of. It reads the database as it is, before any migration; one that
// does not open has none. The folders come first: a deletion beside it
// (yars check, a page of the server) writes the record before it removes one.
func deletions(dir string) map[string]bool {
	out := map[string]bool{}
	ents, _ := os.ReadDir(filepath.Join(dir, "engagements"))
	for _, e := range ents {
		if id, ok := strings.CutPrefix(e.Name(), store.DeletedPrefix); ok {
			out[id] = true
		}
	}
	d, err := db.OpenReadOnly(db.Path(dir))
	if err != nil {
		return out
	}
	defer d.Close()
	if ids, err := d.DeletedIDs(); err == nil {
		maps.Copy(out, ids)
	}
	return out
}

// emptyOfDeleted reports whether engagements/<id> is the empty folder that git
// makes for the pointer of a deleted engagement when it resets the main tree,
// or is gone since it was listed. gone is deletions, asked once and only when
// a folder is empty.
func emptyOfDeleted(dir, id string, gone func() map[string]bool) bool {
	ents, err := os.ReadDir(filepath.Join(dir, "engagements", id))
	if len(ents) > 0 || (err != nil && !errors.Is(err, fs.ErrNotExist)) {
		return false
	}
	return gone()[id]
}

// cutOff reports whether engagements/<id> can only be a creation that a stop
// cut off: the main repository's last commit does not hold it, and it is no
// repository yet, or one with at most the one commit a creation makes. It
// changes nothing.
func cutOff(dir, id string) bool {
	abs := filepath.Join(dir, "engagements", id)
	if held, err := gitIn(dir, "ls-tree", "HEAD", "--", "engagements/"+id); err != nil || held != "" {
		return false
	}
	gd := filepath.Join(abs, ".git")
	fi, err := os.Lstat(gd)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	if !fi.IsDir() {
		return false
	}
	if _, err := gitrepo.Open(abs); err == nil {
		n, err := gitIn(abs, "rev-list", "--count", "--all")
		if err != nil || n == "0" {
			return err == nil
		}
		// a creation's commit holds every file: one beside it is a person's,
		// and the start would remove it from findings/. The option is for an
		// account whose git status leaves such files out
		rest, err := gitIn(abs, "status", "--porcelain", "--ignored", "--untracked-files=normal")
		return n == "1" && err == nil && rest == ""
	}
	// git cannot open it: a git init that was cut off holds no object
	empty := true
	filepath.WalkDir(filepath.Join(gd, "objects"), func(_ string, e fs.DirEntry, err error) error {
		if err != nil {
			empty = empty && errors.Is(err, fs.ErrNotExist)
		} else if !e.IsDir() {
			empty = false
		}
		return nil
	})
	return empty
}

// finishEngagements finishes the engagements that a stop cut off while they
// were made: each gets its repository with every file in it and its place in
// the main one. A retest that misses copies is taken off the lists first, and
// a new engagement loses the rows of a deleted one (store.HideHalfCopied,
// store.ClearOldRows). items is what legacyItems found. It returns their IDs;
// none, and nothing changed, when an item is anything else: data from before
// the database, an engagement the main repository knows, a copy of one. It
// deletes no file. Only a start calls it, with the data folder's lock held.
func finishEngagements(r *gitrepo.Repo, items []string) ([]string, error) {
	ids := unsplit(r.Dir)
	if len(ids) != len(items) || slices.ContainsFunc(ids, func(id string) bool { return !cutOff(r.Dir, id) }) {
		return nil, nil
	}
	d, err := dataDB(r.Dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	st := store.New(r, config.Default(), d)
	for _, id := range ids {
		abs := filepath.Join(r.Dir, "engagements", id)
		// completes a git init that was cut off, and leaves a whole one as it is
		if _, err := gitIn(abs, "init", "-q", "-b", "main"); err != nil {
			return nil, fmt.Errorf("finish engagement %s: %w", id, err)
		}
		committed := hasCommit(r.Dir, id)
		if !committed {
			if _, err := st.HideHalfCopied(id); err != nil {
				return nil, fmt.Errorf("finish engagement %s: %w", id, err)
			}
		}
		// after it: the rows of a retest without a copy are what tells it
		if err := st.ClearOldRows(id); err != nil {
			return nil, fmt.Errorf("finish engagement %s: %w", id, err)
		}
		if committed {
			continue
		}
		// also the files an ignore rule matches, as a creation does: the start
		// removes what is in findings/ and in no commit
		if _, err := gitIn(abs, "add", "-A", "-f", "."); err != nil {
			return nil, fmt.Errorf("finish engagement %s: %w", id, err)
		}
		if _, err := gitIn(abs, "-c", "user.name="+system.Name, "-c", "user.email="+system.Email, "commit", "-q", "--allow-empty", "-m", "engagement "+id+": start"); err != nil {
			return nil, fmt.Errorf("finish engagement %s: %w", id, err)
		}
	}
	// each is a repository with a commit now: this only records them
	if err := splitEngagements(r, io.Discard); err != nil {
		return nil, fmt.Errorf("finish the engagements a stop cut off: %w", err)
	}
	return ids, nil
}

type legacyToken struct {
	User    string `yaml:"user"`
	Hash    string `yaml:"sha256"`
	Created string `yaml:"created"`
}

// cmdMigrate moves accounts, workflow state and chat from the files into the
// database: one database transaction, then one git commit. Running it again
// changes nothing.
func cmdMigrate(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("migrate", flag.ContinueOnError)
	data := dataFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("usage: yars migrate --data <dir>: %q is not a flag", flags.Arg(0))
	}
	r, err := openData(flags, *data)
	if err != nil {
		return err
	}
	if err := checkMigrate(r); err != nil {
		return err
	}
	d, err := commandDB(r.Dir)
	if err != nil {
		return err
	}
	defer d.Close()

	// a retest that a stop left half-copied is not listed, as after a start
	// (finishEngagements). Before step 2, which writes rows from the files:
	// the rows that tell it are a server's
	st := store.New(r, config.Default(), d)
	for _, id := range unsplit(r.Dir) {
		if !cutOff(r.Dir, id) || hasCommit(r.Dir, id) {
			continue
		}
		if hidden, err := st.HideHalfCopied(id); err != nil {
			return fmt.Errorf("retest %s: %w", id, err)
		} else if hidden {
			fmt.Fprintln(out, "retest", id, "misses copies of its findings: it is not listed")
		}
	}

	// 1. accounts and tokens
	users, err := config.LoadUsers(r.Dir)
	if err != nil {
		return fmt.Errorf("users.yaml: %w", err)
	}
	// accounts from before teams and the admin flag get what v5 gave the
	// accounts it found: directors are admins, everyone is on every
	// engagement there is
	var engs []string
	if ents, err := os.ReadDir(filepath.Join(r.Dir, "engagements")); err == nil {
		for _, e := range ents {
			if e.IsDir() && store.ValidID(e.Name()) {
				engs = append(engs, e.Name())
			}
		}
	}
	for _, u := range users {
		if _, ok, err := d.User(u.Username); err != nil {
			return err
		} else if !ok {
			u.IsAdmin = u.IsAdmin || u.Role == "director"
			if err := d.AddUser(u); errors.Is(err, db.ErrUserExists) {
				// two names of users.yaml that differ only in case: the accounts
				// before this one are in the database, and a second run skips them
				return fmt.Errorf("account %s: %w; rename one of the two in .yars/users.yaml and run yars migrate again", u.Username, err)
			} else if err != nil {
				return fmt.Errorf("account %s: %w", u.Username, err)
			}
			for _, eng := range engs {
				if err := d.AddMembers(eng, u.Username); err != nil {
					return err
				}
			}
			fmt.Fprintln(out, "account", u.Username)
		}
	}
	var toks []legacyToken
	if b, err := os.ReadFile(filepath.Join(r.Dir, ".yars", "tokens.yaml")); err == nil {
		if err := yaml.Unmarshal(b, &toks); err != nil {
			return fmt.Errorf("tokens.yaml: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, tk := range toks {
		if _, ok, err := d.User(tk.User); err != nil {
			return err
		} else if !ok { // the account went before the token did
			fmt.Fprintln(out, "skip API token of", tk.User+": no such account")
			continue
		}
		if _, ok, _ := d.TokenUser(tk.Hash); !ok {
			if err := d.AddToken(tk.User, tk.Hash); err != nil {
				return fmt.Errorf("token of %s: %w", tk.User, err)
			}
			fmt.Fprintln(out, "API token of", tk.User)
		}
	}

	// 2. workflow state and chat
	type rewrite struct {
		rel        string
		orig, next []byte
	}
	var rewrites []rewrite
	var removed []string
	err = d.Tx(func(tx *db.Tx) error {
		for _, fd := range findingDirs(r.Dir) {
			eng, base := fd[0], path.Join("engagements", fd[0], "findings", fd[1])
			rel := base + "/finding.md"
			raw, err := os.ReadFile(filepath.Join(r.Dir, rel))
			if err != nil {
				continue
			}
			f, err := finding.Parse(raw)
			if err != nil {
				fmt.Fprintln(out, "skip", rel+":", err)
				continue
			}
			fid := f.Meta.ID
			if l, ok := f.Legacy(); ok {
				for _, k := range l.Keys {
					if err := f.SetMeta(k, nil); err != nil {
						return err
					}
				}
				next := f.Bytes()
				hash := store.ApprovalHash(next)
				st := db.State{Status: l.Status}
				if st.Status == "complete" || st.Status == "reported" {
					st.ApprovedHash = hash // approved for exactly this content
				}
				for _, n := range l.Reviewers {
					rv := db.Reviewer{Name: n}
					for _, c := range l.ClearedBy {
						if c == n {
							rv.ClearedHash = hash // cleared for this content
						}
					}
					st.Reviewers = append(st.Reviewers, rv)
				}
				if l.Returned != nil {
					st.ReturnedBy, st.ReturnedReason = l.Returned.By, l.Returned.Reason
				}
				if l.Retest != nil {
					st.RetestSource, st.RetestResult = l.Retest.Source, l.Retest.Result
				}
				if err := tx.PutState(eng, fid, st); err != nil {
					return err
				}
				rewrites = append(rewrites, rewrite{rel, raw, next})
				fmt.Fprintln(out, "state of", eng+"/"+fid)
			}
			cp := base + "/chat.jsonl"
			if cb, err := os.ReadFile(filepath.Join(r.Dir, cp)); err == nil {
				// ids are unique: a message already stored is this finding's
				// (a migration run again) or a copied folder's, which is told
				theirs := map[string]int{}
				var fileTime time.Time // a line written without a time gets the file's
				if info, err := os.Stat(filepath.Join(r.Dir, cp)); err == nil {
					fileTime = info.ModTime().UTC().Truncate(time.Second)
				}
				for _, m := range chat.Parse(cb) {
					if m.TS.IsZero() {
						m.TS = fileTime
					}
					var hasEng, hasFid string
					err := tx.QueryRow("SELECT eng, fid FROM chat WHERE id = ?", m.ID).Scan(&hasEng, &hasFid)
					switch {
					case errors.Is(err, sql.ErrNoRows):
						if err := tx.AddMessage(eng, fid, m); err != nil {
							return err
						}
					case err != nil:
						return err
					case hasEng != eng || hasFid != fid:
						theirs[hasEng+"/"+hasFid]++
					}
				}
				for _, other := range slices.Sorted(maps.Keys(theirs)) {
					fmt.Fprintf(out, "%d chat messages of %s/%s are already %s's: not copied\n", theirs[other], eng, fid, other)
				}
				removed = append(removed, cp)
				fmt.Fprintln(out, "chat of", eng+"/"+fid)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// 3. files: strip state, drop chat files and the merge rule, ignore the
	// database; one commit
	var paths []string
	// everything changed on disk is put back if the commit fails, so an
	// interrupted migration leaves a clean tree
	backup := map[string][]byte{}
	save := func(rel string) {
		if b, err := os.ReadFile(filepath.Join(r.Dir, rel)); err == nil {
			backup[rel] = b
		}
	}
	restore := func() {
		for rel, b := range backup {
			os.WriteFile(filepath.Join(r.Dir, rel), b, 0o644)
		}
		r.Unstage(paths)
	}
	for _, rw := range rewrites {
		backup[rw.rel] = rw.orig
		if err := os.WriteFile(filepath.Join(r.Dir, rw.rel), rw.next, 0o644); err != nil {
			restore()
			return err
		}
		paths = append(paths, rw.rel)
	}
	for _, p := range removed {
		save(p)
		if r.Tracked(p) {
			paths = append(paths, p)
		}
		os.Remove(filepath.Join(r.Dir, p))
	}
	gaPath := filepath.Join(r.Dir, ".gitattributes")
	save(".gitattributes")
	save(".gitignore")
	if b, err := os.ReadFile(gaPath); err == nil && strings.Contains(string(b), chatUnion) {
		var keep []string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.TrimSpace(l) != chatUnion && l != "" {
				keep = append(keep, l)
			}
		}
		if len(keep) == 0 {
			os.Remove(gaPath)
		} else {
			os.WriteFile(gaPath, []byte(strings.Join(keep, "\n")+"\n"), 0o644)
		}
		paths = append(paths, ".gitattributes")
	}
	if changed, err := writeIgnore(r.Dir); err != nil {
		restore()
		return err
	} else if changed {
		paths = append(paths, ".gitignore")
	}
	if len(paths) > 0 {
		if err := r.Commit(paths, "migrate: workflow state and chat moved to the database", system); err != nil {
			restore()
			return err
		}
	}
	for _, f := range []string{"users.yaml", "tokens.yaml"} {
		p := filepath.Join(r.Dir, ".yars", f)
		if r.Tracked(".yars/" + f) {
			if err := r.Untrack(".yars/"+f, "stop tracking "+f+" (accounts live in the database)", system); err != nil {
				return err
			}
		}
		os.Remove(p)
	}
	// 4. one repository per engagement
	if err := splitEngagements(r, out); err != nil {
		return err
	}
	if items := legacyItems(r.Dir); len(items) > 0 {
		return fmt.Errorf("still not migrated: %s", strings.Join(items, ", "))
	}
	fmt.Fprintln(out, "migrated", r.Dir)
	return nil
}

func gitIn(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "commit.gpgsign=false", "-c", "advice.addEmbeddedRepo=false"}, args...)...)
	cmd.Env = append(os.Environ(), gitrepo.RefFormatEnv) // its init makes refs as files, as gitrepo.Init
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// gitNames runs a git command whose -z output is names: split at NUL and
// never trimmed (a name may start or end with a space).
func gitNames(dir string, args ...string) ([]string, error) {
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return slices.DeleteFunc(strings.Split(string(out), "\x00"), func(f string) bool { return f == "" }), nil
}

// excludeLine is an ignore pattern that matches name and nothing else.
func excludeLine(name string) string {
	var b strings.Builder
	b.WriteByte('/')
	for i, r := range name {
		if strings.ContainsRune(`\*?[`, r) || (r == ' ' && strings.TrimRight(name[i:], " ") == "") {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// importFiles commits what the engagement folder abs holds beyond its
// history, but what is excluded: named, since the commit adds what it is
// given.
func importFiles(abs, id string) error {
	files, err := gitNames(abs, "ls-files", "-z", "-o", "-m", "-d", "--exclude-standard")
	if err != nil || len(files) == 0 {
		return err
	}
	er, err := gitrepo.Open(abs)
	if err != nil {
		return err
	}
	return er.Commit(slices.Compact(slices.Sorted(slices.Values(files))), "engagement "+id+": import", system)
}

// ownRepo reports whether engagements/<id> is already a repository.
func ownRepo(dir, id string) bool {
	return exists(filepath.Join(dir, "engagements", id, ".git"))
}

// hasCommit reports whether engagements/<id> is a repository with a commit.
func hasCommit(dir, id string) bool {
	if !ownRepo(dir, id) { // git would answer for the main repository
		return false
	}
	head, _ := gitIn(filepath.Join(dir, "engagements", id), "rev-parse", "-q", "--verify", "HEAD")
	return head != ""
}

// splitEngagements turns every engagements/<id> folder of the main repo into
// a repository of its own, keeping that engagement's history (git subtree
// split; one import commit if that fails), and records them as submodules in
// one main-repo commit.
func splitEngagements(r *gitrepo.Repo, out io.Writer) error {
	ents, _ := os.ReadDir(filepath.Join(r.Dir, "engagements"))
	var paths []string
	gm, _ := os.ReadFile(filepath.Join(r.Dir, ".gitmodules"))
	gone := sync.OnceValue(func() map[string]bool { return deletions(r.Dir) })
	for _, e := range ents {
		id := e.Name()
		if !e.IsDir() || !store.ValidID(id) || ownRepo(r.Dir, id) || emptyOfDeleted(r.Dir, id, gone) {
			continue
		}
		p, abs := "engagements/"+id, filepath.Join(r.Dir, "engagements", id)
		branch := "yars-split-" + id
		split := false
		// what the main repository ignored there (untracked: what it tracked
		// is the engagement's, an ignore rule or not) stays out of the new one
		ignored, err := gitNames(r.Dir, "ls-files", "-z", "-o", "-i", "--directory", "--exclude-standard", "--", p)
		if err != nil {
			return err
		}
		if tracked, _ := gitIn(r.Dir, "ls-files", "--", p); tracked != "" {
			if _, err := gitIn(r.Dir, "subtree", "split", "-q", "-P", p, "-b", branch, "HEAD"); err == nil {
				split = true
			} else {
				fmt.Fprintln(out, "history of", id, "could not be kept (", err, "); importing its current files")
			}
			if _, err := gitIn(r.Dir, "rm", "-r", "-q", "--cached", "--", p); err != nil {
				return err
			}
		}
		if _, err := gitIn(abs, "init", "-q", "-b", "main"); err != nil {
			return err
		}
		var exclude []string
		for _, f := range ignored {
			exclude = append(exclude, excludeLine(strings.TrimPrefix(f, p+"/")))
		}
		if len(exclude) > 0 {
			if err := os.WriteFile(filepath.Join(abs, ".git", "info", "exclude"), []byte(strings.Join(exclude, "\n")+"\n"), 0o644); err != nil {
				return err
			}
		}
		if split {
			if _, err := gitIn(abs, "fetch", "-q", r.Dir, branch); err != nil {
				return err
			}
			if _, err := gitIn(abs, "reset", "-q", "FETCH_HEAD"); err != nil {
				return err
			}
			gitIn(r.Dir, "branch", "-q", "-D", branch)
		}
		// anything not in the split history (or everything, without it)
		if err := importFiles(abs, id); err != nil {
			return err
		}
		fmt.Fprintln(out, "engagement", id, "is now its own repository")
	}
	// Register every engagement repository (converted now or by an earlier,
	// interrupted run): it needs a commit, a .gitmodules entry and a pointer.
	ents, _ = os.ReadDir(filepath.Join(r.Dir, "engagements"))
	orig := gm
	gm = append([]byte(nil), gm...)
	for _, e := range ents {
		id := e.Name()
		if !e.IsDir() || !store.ValidID(id) || !ownRepo(r.Dir, id) {
			continue
		}
		p, abs := "engagements/"+id, filepath.Join(r.Dir, "engagements", id)
		if head, _ := gitIn(abs, "rev-parse", "-q", "--verify", "HEAD"); head == "" {
			// an interrupted run's repository gets its files now; one with
			// none still gets a first commit
			if err := importFiles(abs, id); err != nil {
				return err
			}
		}
		if head, _ := gitIn(abs, "rev-parse", "-q", "--verify", "HEAD"); head == "" {
			if _, err := gitIn(abs, "-c", "user.name="+system.Name, "-c", "user.email="+system.Email, "commit", "-q", "--allow-empty", "-m", "engagement "+id+": start"); err != nil {
				return err
			}
		}
		entry := strings.Contains(string(gm), `[submodule "`+p+`"]`)
		if !entry {
			if len(gm) > 0 && gm[len(gm)-1] != '\n' {
				gm = append(gm, '\n')
			}
			gm = append(gm, store.SubmoduleEntry(id)...)
		}
		if link, _ := r.Gitlink("HEAD", p); !entry || link == "" {
			// a start after a failed run put main's files of it back into the
			// index, and git add records no pointer over them
			if staged, _ := gitIn(r.Dir, "ls-files", "-s", "--", p); staged != "" && !strings.HasPrefix(staged, "160000 ") {
				if _, err := gitIn(r.Dir, "rm", "-r", "-q", "--cached", "--", p); err != nil {
					return err
				}
			}
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	gmPath := filepath.Join(r.Dir, ".gitmodules")
	if err := os.WriteFile(gmPath, gm, 0o644); err != nil {
		return err
	}
	if err := r.Commit(append([]string{".gitmodules"}, paths...), "migrate: one repository per engagement", system); err != nil {
		os.WriteFile(gmPath, orig, 0o644) // a re-run finishes the job
		return err
	}
	return nil
}

// registered reports whether the main repo points at engagements/<id> and
// .gitmodules has its entry.
func registered(dir, id string) bool {
	p := "engagements/" + id
	gm, _ := os.ReadFile(filepath.Join(dir, ".gitmodules"))
	tree, _ := gitIn(dir, "ls-tree", "HEAD", "--", p)
	return strings.Contains(string(gm), `[submodule "`+p+`"]`) && strings.HasPrefix(tree, "160000 ")
}
