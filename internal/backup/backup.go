// Package backup writes a data folder to a ZIP and turns a ZIP back into a
// data folder. The website's download, yars backup and yars restore all use
// it.
package backup

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/seal"
	"github.com/abno525/yars/internal/store"
)

// Options says what a backup holds beyond the data.
type Options struct {
	WithKey bool // .yars/secret.key, which decrypts stored AI and personal keys, webhook secrets and the keys of two-factor login
	// TempDir is where the copy of the database is taken while the ZIP is
	// written; "" is TMPDIR.
	TempDir string
	// Recipients are the public keys the ZIP is encrypted to; none, and it is
	// plain.
	Recipients []seal.Recipient
}

// Locker is what Write holds while it copies a repository; nil copies without
// locks.
type Locker interface {
	LockMain() (unlock func())
	LockEngagement(id string) (unlock func())
}

// Skip reports files a backup leaves out: the live database and its side
// files (a snapshot goes in instead), the snapshots taken before migrations,
// git's lock files (a commit in progress; restored, they would stop every
// later commit), evidence whose upload is under way, an issued report that is
// being written, the work folder and, unless withKey, the secret key.
func Skip(rel string, withKey bool) bool {
	switch {
	case rel == ".yars/yars.db",
		rel == ".yars/yars.db.lock", // the lock file of yars serve: empty, made again at the next start
		strings.HasPrefix(rel, ".yars/yars.db-"),
		strings.HasPrefix(rel, ".yars/yars.db.before-"):
		return true
	case strings.HasSuffix(rel, ".lock") && (strings.HasPrefix(rel, ".git/") || strings.Contains(rel, "/.git/")):
		return true
	case strings.HasPrefix(rel, evidenceDir+"/") && strings.HasPrefix(path.Base(rel), ".tmp-"),
		strings.HasPrefix(rel, issuedDir+"/") && strings.HasSuffix(rel, ".yars-tmp"):
		return true
	case rel == metaEntry:
		// Write makes this entry itself; a file of that name on disk is not it
		return true
	case leftOut(rel):
		return true
	case rel == ".yars/secret.key":
		return !withKey
	}
	return false
}

// The folders with files kept outside git, each with a folder per engagement:
// evidence, and the reports that were issued.
const (
	evidenceDir = ".yars/evidence"
	issuedDir   = ".yars/issued"
)

// WorkDir is where yars backup keeps its working copies while backups are
// encrypted: clear text, as all of the data folder is. No backup holds it, and
// git ignores it.
const WorkDir = ".yars/work"

// viewsDir is where YARS 1.1 kept a copy of the main repository for each
// account that cloned it. Nothing reads them, and the start removes them.
const viewsDir = ".yars/views"

// leftOut reports whether rel is one of these two folders or in it. The backup
// of an older YARS can hold them; a restore leaves them out.
func leftOut(rel string) bool {
	return rel == WorkDir || strings.HasPrefix(rel, WorkDir+"/") || rel == viewsDir || strings.HasPrefix(rel, viewsDir+"/")
}

// metaEntry is the ZIP entry that holds the commit each repository was at
// when the database snapshot was taken.
const metaEntry = ".yars/backup.json"

// maxMeta is the most of metaEntry a restore reads.
const maxMeta = 1 << 20

// meta is metaEntry: the main repository's HEAD and each engagement
// repository's, read just before the snapshot ("" for one without a commit).
// An engagement folder that is no repository has no entry.
type meta struct {
	Version     int               `json:"version"`
	Main        string            `json:"main"`
	Engagements map[string]string `json:"engagements"`
}

// Write streams a ZIP of dataDir to w and returns the bytes written: the
// issued reports (under no lock), the main repo (under the main lock), each
// engagements/<id> repo (under its lock, one at a time), the evidence (under
// no lock), the commits they were at when the snapshot was taken
// (.yars/backup.json), then a snapshot of the database as .yars/yars.db. Only
// regular files and folders go in; links could point out of the data folder.
// File modes are kept, so rule scripts stay executable (git hooks are in the
// ZIP too; a restore leaves them out).
//
// The issued reports come right after the snapshot, which has their rows. One
// that is issued or removed in between is in the ZIP as a file without a row,
// or a row without its file: yars check names both.
//
// Evidence can be gigabytes, so no edit waits for it. It is never written in
// place, and it comes after the repositories: the bytes of every pointer in
// the ZIP are there too, unless they were purged meanwhile. Those that a finding
// took along to another engagement meanwhile are fetched from there (carried).
//
// The commits are read before the snapshot, and with them the list of
// engagement folders, the only ones copied. A commit that lands later is in
// the ZIP, and a restore resets its repository to the recorded one: the
// database is then never behind the files. A history rewritten meanwhile (a
// purge) no longer holds the recorded commit, and Write fails. It fails too
// when an engagement is deleted meanwhile, unless the snapshot has the record
// of it already: a ZIP never holds an engagement's rows without its files. And
// it fails when findings keep moving between engagements (readState).
//
// A ZIP that a restore would refuse for a name in it is not made: Write says
// the name (ErrNotRestorable). What the files hold is not looked at here.
//
// With Options.Recipients the ZIP is encrypted on its way to w, and the bytes
// written are those of the encrypted file. The copy of the database in TempDir
// is clear text all the same, while Write runs.
func Write(w io.Writer, dataDir string, d *db.DB, l Locker, o Options) (int64, error) {
	// a data folder reached through a link is walked where it is
	dataDir, err := filepath.EvalSymlinks(dataDir)
	if err != nil {
		return 0, err
	}
	tmp, err := os.MkdirTemp(o.TempDir, "yars-backup-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmp)
	st, err := readState(dataDir, tmp, d, nil)
	if err != nil {
		return 0, err
	}
	heads, engs, aside, snap := st.heads, st.engs, st.aside, st.snap
	// the snapshot's word and not the live database's, which may know more than
	// the copy holds
	deleted := sync.OnceValues(func() (map[string]bool, error) { return deletedIn(snap) })
	for _, id := range aside {
		if gone, err := deleted(); err != nil {
			return 0, err
		} else if !gone[id] { // its rows would be in the copy
			return 0, errDeleted(id)
		}
	}
	cw := &countWriter{w: w}
	var out io.Writer = cw
	var sealed io.WriteCloser
	if len(o.Recipients) > 0 {
		if sealed, err = seal.NewWriter(cw, o.Recipients); err != nil {
			return cw.n, err
		}
		out = sealed
	}
	zw := zip.NewWriter(out)
	b := &writer{zw: zw, root: dataDir, withKey: o.WithKey}

	if err := b.walkOutside(issuedDir); err != nil {
		return cw.n, err
	}
	unlock := lockMain(l)
	err = stillHolds(dataDir, heads.Main, "main repository")
	if err == nil {
		err = b.walk(dataDir, true)
	}
	unlock()
	if err != nil {
		return cw.n, err
	}
	var copied []string
	isGone := func(id string) bool {
		_, err := os.Lstat(filepath.Join(dataDir, "engagements", id))
		return os.IsNotExist(err)
	}
	for _, id := range engs {
		dir := filepath.Join(dataDir, "engagements", id)
		unlock := lockEngagement(l, id)
		if isGone(id) {
			unlock()
			// gone since it was listed. Deleted, and the copy of the database
			// says so: the first start of the restored folder takes its pointer
			// out. Or an engagement that could not be made
			if gone, err := deleted(); err != nil {
				return cw.n, err
			} else if !gone[id] {
				if named, err := names(dataDir, heads.Main, id); err != nil {
					return cw.n, err
				} else if named {
					return cw.n, errDeleted(id)
				}
			}
			delete(heads.Engagements, id)
			continue
		}
		err = stillHolds(dir, heads.Engagements[id], "engagements/"+id)
		if err == nil {
			err = b.walk(dir, false)
		}
		unlock()
		if err != nil && isGone(id) { // in the middle of a copy without locks
			err = errDeleted(id)
		}
		if err != nil {
			return cw.n, err
		}
		copied = append(copied, id)
	}
	if err := b.walkOutside(evidenceDir); err != nil {
		return cw.n, err
	}
	if err := b.carried(d, st.evidence); err != nil {
		return cw.n, err
	}
	// a deletion moves the folder away before it removes any evidence: one that
	// is still there has all of its evidence in the ZIP
	for _, id := range copied {
		if isGone(id) {
			return cw.n, errDeleted(id)
		}
	}
	if err := b.names.lay.refuse(); err != nil {
		return cw.n, notRestorable(err)
	}
	if err := b.writeMeta(heads); err != nil {
		return cw.n, err
	}
	info, err := os.Stat(snap)
	if err == nil {
		err = b.add(snap, ".yars/yars.db", info)
	}
	if err == nil {
		err = zw.Close()
	}
	if err == nil && sealed != nil {
		err = sealed.Close() // writes the last piece: before the bytes are counted
	}
	return cw.n, err
}

// state is a data folder at one moment: the commits, the engagement folders
// and a copy of the database.
type state struct {
	heads       meta
	engs, aside []string // aside: the ones whose folder a deletion set aside
	evidence    []string // the files in evidenceDir, as "acme/<hash>"
	snap        string   // the copy's path
}

// stateTries is how often readState reads the state, and stateWait the pause
// before it reads it again: a move ends within moments.
const (
	stateTries = 3
	stateWait  = 200 * time.Millisecond
)

// ErrMeanwhile is in each error of Write about a change that came while the
// backup was taken: nothing is wrong with the data folder.
var ErrMeanwhile = errors.New("take the backup again")

var errMoved = fmt.Errorf("a finding was moved while the backup was taken; %w", ErrMeanwhile)

// readState reads the commit of each repository and takes the snapshot, in a
// file in tmp. A finding that moves between two engagements meanwhile would be
// in both, or in neither with its comments: the two are then read again.
// between (a test hook, or nil) runs before each snapshot.
func readState(dataDir, tmp string, d *db.DB, between func()) (state, error) {
	for try := range stateTries {
		if try > 0 {
			time.Sleep(stateWait)
		}
		before, err := d.MoveStamp()
		if err != nil {
			return state{}, err
		}
		st, err := readHeads(dataDir)
		if err != nil {
			return st, err
		}
		if st.evidence, err = listEvidence(dataDir); err != nil {
			return st, err
		}
		if between != nil {
			between()
		}
		st.snap = filepath.Join(tmp, fmt.Sprintf("yars-%d.db", try)) // VACUUM INTO takes no file that is there
		if err := d.Snapshot(st.snap); err != nil {
			return st, err
		}
		// private in the ZIP, as the live database is (VACUUM INTO makes 0644)
		if err := os.Chmod(st.snap, 0o600); err != nil {
			return st, err
		}
		if still, err := nothingMoved(dataDir, d, st, before); err != nil || still {
			return st, err
		}
		if err := os.Remove(st.snap); err != nil {
			return st, err
		}
	}
	return state{}, errMoved
}

// nothingMoved reports whether no finding moved while st was read: no move
// began or ended since the stamp before, and the engagements of an open one are
// at the commits st has. An open one that waits is no hindrance: the first
// start of the restored folder settles it.
func nothingMoved(dataDir string, d *db.DB, st state, before string) (bool, error) {
	open, err := d.OpenMoves()
	if err != nil {
		return false, err
	}
	for _, m := range open {
		for _, id := range []string{m.FromEng, m.ToEng} {
			if !store.ValidID(id) {
				continue // a row changed by hand: a start drops it
			}
			// one that does not read has no commit in st either
			if h, _ := gitrepo.ReadHead(filepath.Join(dataDir, "engagements", id)); h != st.heads.Engagements[id] {
				return false, nil
			}
		}
	}
	after, err := d.MoveStamp() // last: a move that ended since OpenMoves shows here
	return after == before, err
}

// readHeads reads the commit of each repository, and which engagements there
// are.
func readHeads(dataDir string) (state, error) {
	st := state{heads: meta{Version: 1, Engagements: map[string]string{}}}
	var err error
	if st.heads.Main, err = gitrepo.ReadHead(dataDir); err != nil {
		return st, fmt.Errorf("main repository: %w", err)
	}
	// a linked engagements folder is not followed, as the main walk does not
	if fi, err := os.Lstat(filepath.Join(dataDir, "engagements")); err != nil || !fi.IsDir() {
		return st, nil
	}
	ents, err := os.ReadDir(filepath.Join(dataDir, "engagements"))
	if err != nil {
		return st, err
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if id, ok := strings.CutPrefix(e.Name(), store.DeletedPrefix); ok {
			st.aside = append(st.aside, id)
			continue
		}
		st.engs = append(st.engs, e.Name())
		// a folder that is no repository, or one that does not read, is
		// copied as it is and has no commit recorded
		if h, err := gitrepo.ReadHead(filepath.Join(dataDir, "engagements", e.Name())); err == nil {
			st.heads.Engagements[e.Name()] = h
		}
	}
	return st, nil
}

// listEvidence lists the evidence of every engagement, as "acme/<hash>".
func listEvidence(dataDir string) (files []string, err error) {
	root := filepath.Join(dataDir, filepath.FromSlash(evidenceDir))
	engs, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range engs {
		if !e.IsDir() {
			continue
		}
		held, err := os.ReadDir(filepath.Join(root, e.Name()))
		if err != nil && !os.IsNotExist(err) { // gone with its engagement
			return nil, err
		}
		for _, f := range held {
			if rel := e.Name() + "/" + f.Name(); f.Type().IsRegular() && !Skip(evidenceDir+"/"+rel, false) {
				files = append(files, rel)
			}
		}
	}
	return files, nil
}

// carried adds the evidence of was, the files there were when the state was
// read, that the walk did not find because a move took it out of its engagement
// since: the repositories in the ZIP have the finding where it was. The bytes are
// those that an engagement it can be in now holds (movedTo). A file that none of
// them holds was purged.
func (b *writer) carried(d *db.DB, was []string) error {
	for range stateTries {
		before, err := d.MoveStamp()
		if err != nil {
			return err
		}
		missing := false
		to := map[string][]string{} // where the findings of an engagement went
		for _, rel := range was {
			if b.evidence[rel] {
				continue
			}
			eng, sha, _ := strings.Cut(rel, "/")
			if _, read := to[eng]; !read {
				if to[eng], err = movedTo(d, eng); err != nil {
					return err
				}
			}
			for _, id := range to[eng] {
				p := filepath.Join(b.root, filepath.FromSlash(evidenceDir), id, sha)
				if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
					if err := b.add(p, evidenceDir+"/"+rel, info); err != nil {
						return err
					}
				}
				if b.evidence[rel] {
					break
				}
			}
			missing = missing || !b.evidence[rel]
		}
		// a file can have gone on to a third engagement while it was looked for
		if after, err := d.MoveStamp(); err != nil || !missing || after == before {
			return err
		}
	}
	return errMoved
}

// movedTo lists eng, where a finding can be back by now, and the engagements that
// findings of it were moved to, and on from there, also by a move that is not
// finished.
func movedTo(d *db.DB, eng string) ([]string, error) {
	open, err := d.OpenMoves()
	if err != nil {
		return nil, err
	}
	reached := []string{eng}
	for i := 0; i < len(reached); i++ {
		moves, err := d.MovesFrom(reached[i])
		if err != nil {
			return nil, err
		}
		for _, m := range append(moves, open...) {
			if m.FromEng == reached[i] && store.ValidID(m.ToEng) && !slices.Contains(reached, m.ToEng) {
				reached = append(reached, m.ToEng)
			}
		}
	}
	return reached, nil
}

func errDeleted(id string) error {
	return fmt.Errorf("engagements/%s: deleted while the backup was taken; %w", id, ErrMeanwhile)
}

// deletedIn are the deleted engagements the copy of the database at snap has
// a record of.
func deletedIn(snap string) (map[string]bool, error) {
	d, err := db.OpenReadOnly(snap)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.DeletedIDs()
}

// names reports whether the main repository's commit has a pointer for the
// engagement id ("" is a repository that had no commit).
func names(dataDir, commit, id string) (bool, error) {
	if commit == "" {
		return false, nil
	}
	links, err := (&gitrepo.Repo{Dir: dataDir}).Gitlinks(commit, "engagements")
	return links[id] != "", err
}

// stillHolds checks, under the repository's lock and before it is copied,
// that the commit recorded for it is still in its history ("" is a
// repository that had no commit, or none recorded: nothing to check).
func stillHolds(dir, commit, name string) error {
	if commit == "" {
		return nil
	}
	// not moved since: nothing to ask git (a repository git cannot read is
	// still copied, and a restore says what is wrong with it)
	if h, err := gitrepo.ReadHead(dir); err == nil && h == commit {
		return nil
	}
	if !(&gitrepo.Repo{Dir: dir}).InHistory(commit) {
		return fmt.Errorf("%s: its history changed while the backup was taken (commit %.7s is no longer in it); %w", name, commit, ErrMeanwhile)
	}
	return nil
}

// writeMeta writes metaEntry.
func (b *writer) writeMeta(m meta) error {
	js, err := json.Marshal(m)
	if err != nil {
		return err
	}
	h := &zip.FileHeader{Name: metaEntry, Method: zip.Deflate}
	h.SetMode(0o600)
	out, err := b.zw.CreateHeader(h)
	if err != nil {
		return err
	}
	_, err = out.Write(js)
	return err
}

func lockMain(l Locker) func() {
	if l == nil {
		return func() {}
	}
	return l.LockMain()
}

func lockEngagement(l Locker, id string) func() {
	if l == nil {
		return func() {}
	}
	return l.LockEngagement(id)
}

type writer struct {
	zw      *zip.Writer
	root    string
	withKey bool
	names   nameCheck // of the entries so far
	// evidence has the files of evidenceDir in the ZIP so far, as "acme/<hash>"
	evidence map[string]bool

	beforeInfo func(path string) // test hook: runs before an entry is read
}

// notRestorable is what a restore says of a name in the backup, as an error of
// Write.
func notRestorable(err error) error { return fmt.Errorf("%w: %w", ErrNotRestorable, err) }

// walkOutside adds a folder of files kept outside git. A data folder that
// never had one has no such folder.
func (b *writer) walkOutside(rel string) error {
	if err := b.walk(filepath.Join(b.root, filepath.FromSlash(rel)), false); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// walk adds every folder and regular file under from. With main set, the
// engagement repos (folders under engagements/), the evidence and the issued
// reports are left for their own walks. A file or folder that is gone by the
// time it is read (git's temporary files, when the copy takes no lock; purged
// evidence; a report that was taken back) is left out.
func (b *writer) walk(from string, main bool) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && p != from {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(b.root, p)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if main && d.IsDir() && (strings.HasPrefix(rel, "engagements/") || rel == evidenceDir || rel == issuedDir) {
			return fs.SkipDir
		}
		if d.IsDir() && rel == WorkDir { // the data folder once more, of a backup that runs beside this one
			return fs.SkipDir
		}
		if Skip(rel, b.withKey) {
			return nil
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		if b.beforeInfo != nil {
			b.beforeInfo(p)
		}
		info, err := d.Info()
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			return b.dir(rel, info)
		}
		return b.add(p, rel, info)
	})
}

func (b *writer) dir(rel string, info fs.FileInfo) error {
	h, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	h.Name = rel + "/"
	if err := b.names.add(h.Name, info.Mode()); err != nil {
		return notRestorable(err)
	}
	_, err = b.zw.CreateHeader(h)
	return err
}

func (b *writer) add(src, rel string, info fs.FileInfo) error {
	h, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	h.Name, h.Method = rel, zip.Deflate
	f, err := os.Open(src)
	if os.IsNotExist(err) {
		return nil // removed since it was listed
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := b.names.add(h.Name, info.Mode()); err != nil {
		return notRestorable(err)
	}
	out, err := b.zw.CreateHeader(h)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, f); err != nil {
		return err
	}
	if e, ok := strings.CutPrefix(rel, evidenceDir+"/"); ok {
		if b.evidence == nil {
			b.evidence = map[string]bool{}
		}
		b.evidence[e] = true
	}
	return nil
}

// countWriter counts the bytes written through it (the backup's size).
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
