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
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/seal"
)

// Report says what a backup holds.
type Report struct {
	Schema      int  // of the database in the backup
	Engagements int  // engagements/<id> that are repositories
	Findings    int  // findings/<dir>/finding.md files, in the restored folder
	HasKey      bool // .yars/secret.key is in the backup
	// PointInTime: every repository is at the commit it had when the
	// database snapshot was taken. A backup that records no commits (one an
	// earlier YARS wrote) is not.
	PointInTime bool
	// NotReset names the repositories left as they were unpacked, because
	// the backup records no usable commit for them: "main" and engagement
	// IDs, ", " between. "" when PointInTime, and for a backup that records
	// no commits at all.
	NotReset string
	// TwoFactor counts the accounts with two-factor login. Without the key
	// in the backup (HasKey) only their recovery codes log them in.
	TwoFactor int
	// Deliveries counts the webhook deliveries that waited at the time of
	// the backup. The restore gave them up.
	Deliveries int
}

// ErrNewer refuses a backup whose database a newer YARS wrote.
var ErrNewer = errors.New("backup from a newer YARS")

var (
	// ErrEncrypted: the backup is encrypted and no key was given.
	ErrEncrypted = errors.New("the backup is encrypted")
	// ErrNoKey: none of the keys given opens it. Damage in the file's header
	// can read as this too.
	ErrNoKey = errors.New("no key opens this backup")
	// ErrNotRestorable: Write made no backup, since a restore would refuse it
	// for a name in it.
	ErrNotRestorable = errors.New("not restorable")
)

const dbEntry = ".yars/yars.db"

// Restore is RestoreSealed without a key: a plain ZIP.
func Restore(zipPath, destDir string) (Report, error) {
	return restore(zipPath, destDir, "", nil)
}

// RestoreSealed unpacks the backup at path into destDir (missing or empty),
// resets every repository to the commit the backup records for it, and
// verifies the result: the database opens and passes quick_check, and every
// repository passes git fsck.
// Nothing is unpacked before every entry is known to be a plain file or
// folder inside the data folder and the database is not newer than this
// build; on a failure destDir is as it was before. A repository the backup
// records no usable commit for stays as unpacked and is named in the report;
// that never fails the restore.
//
// The backup may be encrypted to one of keys; its first bytes say so, not its
// name. It is decrypted whole, into destDir, before anything of it is read: a
// file cut short or changed (seal.ErrDamaged) is never unpacked. A plain
// backup is restored whatever keys are given.
func RestoreSealed(path, destDir string, keys []seal.Identity) (Report, error) {
	return restore(path, destDir, "", keys)
}

// restore is RestoreSealed with the database's copy for its schema check
// taken in tempDir ("" is TMPDIR). That of an encrypted backup is in destDir:
// its clear text goes nowhere else.
func restore(path, destDir, tempDir string, keys []seal.Identity) (Report, error) {
	var rep Report
	if fi, err := os.Stat(destDir); err == nil {
		if !fi.IsDir() {
			return rep, fmt.Errorf("%s is a file; restore into a new folder", destDir)
		}
		ents, err := os.ReadDir(destDir)
		if err != nil {
			return rep, err
		}
		if len(ents) > 0 {
			return rep, fmt.Errorf("%s is not empty; restore into a new folder", destDir)
		}
	} else if !os.IsNotExist(err) {
		return rep, err
	}
	dest := &target{dir: filepath.Clean(destDir)}

	f, err := os.Open(path)
	if err != nil {
		return rep, err
	}
	defer f.Close()
	head := make([]byte, seal.HeadLen)
	n, err := f.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return rep, err
	}
	if !seal.IsSealed(head[:n]) {
		fi, err := f.Stat()
		if err != nil {
			return rep, err
		}
		rep, err := restoreZip(f, fi.Size(), path, dest, tempDir)
		if err != nil {
			dest.undo()
		}
		return rep, err
	}

	if len(keys) == 0 {
		return rep, ErrEncrypted
	}
	r, err := seal.NewReader(f, keys)
	if errors.Is(err, seal.ErrNoMatch) {
		return rep, ErrNoKey
	}
	if err != nil {
		return rep, err
	}
	if err := dest.take(); err != nil { // the clear text is written into it
		return rep, err
	}
	c, err := decrypt(r, dest.dir)
	if err == nil {
		rep, err = restoreZip(c.f, c.size, path, dest, dest.dir)
		// closed before the undo below: some file systems keep a name for a
		// removed file that is open
		if cerr := c.close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		dest.undo()
	}
	return rep, err
}

// target is the folder a restore writes into. Two restores can be given the
// same one, and both find it missing or empty: it is of the one that makes
// .yars in it (take), and only that one clears it after a failure (undo).
type target struct {
	dir   string
	taken bool
	made  bool // the folder too is this restore's
}

// take makes the folder this restore's, before anything is written into it.
func (t *target) take() error {
	if t.taken {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(t.dir), 0o700); err != nil {
		return err
	}
	err := os.Mkdir(t.dir, 0o700)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	made := err == nil
	err = os.Mkdir(filepath.Join(t.dir, ".yars"), 0o700)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s: another restore writes into it; restore into a new folder", t.dir)
		}
		if made {
			os.Remove(t.dir)
		}
		return err
	}
	ents, err := os.ReadDir(t.dir)
	if err == nil && len(ents) > 1 {
		err = fmt.Errorf("%s is not empty; restore into a new folder", t.dir)
	}
	if err != nil {
		os.Remove(filepath.Join(t.dir, ".yars"))
		return err
	}
	t.taken, t.made = true, made
	return nil
}

// undo puts the folder back as it was before take. .yars goes last: until
// then no other restore has the folder.
func (t *target) undo() {
	if !t.taken {
		return
	}
	ents, _ := os.ReadDir(t.dir)
	for _, e := range ents {
		if e.Name() != ".yars" {
			os.RemoveAll(filepath.Join(t.dir, e.Name()))
		}
	}
	os.RemoveAll(filepath.Join(t.dir, ".yars"))
	if t.made {
		os.Remove(t.dir)
	}
}

// clearFile is the decrypted ZIP of an encrypted backup, while it is
// restored.
type clearFile struct {
	f    *os.File
	size int64
	name string // "" once it is removed
}

// decrypt writes the whole of r to a file in dir, for the owner alone. The
// file's name is removed at once, so nothing of it stays after a crash; where
// the system refuses that for an open file, close removes it.
func decrypt(r io.Reader, dir string) (*clearFile, error) {
	f, err := os.CreateTemp(dir, ".yars-restore-*") // 0600
	if err != nil {
		return nil, err
	}
	c := &clearFile{f: f, name: f.Name()}
	if os.Remove(c.name) == nil {
		c.name = ""
	}
	if c.size, err = io.Copy(f, r); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func (c *clearFile) close() error {
	err := c.f.Close()
	if c.name != "" {
		if rerr := os.Remove(c.name); err == nil {
			err = rerr
		}
	}
	return err
}

// restoreZip restores the plain ZIP in r; path is the backup's name for the
// errors. It takes dest once the backup is known to be one, and leaves it to
// the caller to undo after a failure.
func restoreZip(r io.ReaderAt, size int64, path string, dest *target, tempDir string) (Report, error) {
	var rep Report
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return rep, err
	}
	var dbFile, metaFile *zip.File
	var names nameCheck
	for _, f := range zr.File {
		if err := names.add(f.Name, f.Mode()); err != nil {
			return rep, err
		}
		switch name := strings.TrimSuffix(f.Name, "/"); {
		case name == dbEntry && !f.Mode().IsDir():
			dbFile = f
		case name == metaEntry && !f.Mode().IsDir() && metaFile == nil:
			metaFile = f
		case name == ".yars/secret.key":
			rep.HasKey = true
		}
	}
	if dbFile == nil {
		return rep, fmt.Errorf("%s holds no %s; it is not a YARS backup", path, dbEntry)
	}
	if err := names.lay.refuse(); err != nil {
		return rep, err
	}
	if rep.Schema, err = schemaIn(dbFile, tempDir); err != nil {
		return rep, fmt.Errorf("%s: %w", dbEntry, err)
	}
	if rep.Schema > db.SchemaVersion {
		return rep, fmt.Errorf("%w (schema %d, this yars writes %d); upgrade yars first", ErrNewer, rep.Schema, db.SchemaVersion)
	}

	if err := dest.take(); err != nil {
		return rep, err
	}
	if err := unpack(zr.File, dest.dir); err != nil {
		return rep, err
	}
	// after unpack, which dropped the hooks and wrote the git configs again:
	// git runs nothing of the ZIP's
	if m, ok := readMeta(metaFile); ok {
		left, err := rewind(dest.dir, m)
		if err != nil {
			return rep, err
		}
		rep.PointInTime, rep.NotReset = len(left) == 0, strings.Join(left, ", ")
	}
	if err := check(dest.dir, &rep); err != nil {
		return rep, err
	}
	rep.Findings = countFindings(dest.dir)
	return rep, nil
}

// readMeta reads the commits a backup records. A backup without the entry
// (an earlier YARS wrote it), and an entry that does not read, record none.
func readMeta(f *zip.File) (meta, bool) {
	var m meta
	if f == nil {
		return m, false
	}
	rc, err := f.Open()
	if err != nil {
		return m, false
	}
	b, err := io.ReadAll(io.LimitReader(rc, maxMeta+1))
	rc.Close()
	if err != nil || len(b) > maxMeta || json.Unmarshal(b, &m) != nil || m.Version != 1 {
		return meta{}, false
	}
	return m, true
}

// rewind resets the unpacked main repository and every unpacked engagement
// repository to the commit m records for it, and returns the ones it left as
// they were: "main", engagement IDs. The folders on disk are looked up in m;
// a name m holds never becomes a path. An error is a reset that failed part
// way.
func rewind(dest string, m meta) ([]string, error) {
	var left []string
	ok, err := rewindRepo(dest, m.Main, true)
	if err != nil {
		return nil, fmt.Errorf("main repository: %w", err)
	}
	if !ok {
		left = append(left, "main")
	}
	ents, err := os.ReadDir(filepath.Join(dest, "engagements"))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, e := range ents {
		dir := filepath.Join(dest, "engagements", e.Name())
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
			continue
		}
		commit, recorded := m.Engagements[e.Name()]
		ok, err := rewindRepo(dir, commit, recorded)
		if err != nil {
			return nil, fmt.Errorf("engagements/%s: %w", e.Name(), err)
		}
		if !ok {
			left = append(left, shownName(e.Name()))
		}
	}
	return left, nil
}

// rewindRepo resets the repository at dir to commit and reports whether it
// is now where the backup recorded it. It is left alone, and false, when
// nothing is recorded for it, when commit is not a commit id, and when the
// commit is not in the unpacked branch's history (a history rewritten while
// the backup was taken, or a ZIP put together by hand). A repository
// recorded without a commit ("") is right when it still has none.
func rewindRepo(dir, commit string, recorded bool) (bool, error) {
	if !recorded {
		return false, nil
	}
	if commit == "" {
		h, err := gitrepo.ReadHead(dir)
		return err == nil && h == "", nil
	}
	if !gitrepo.IsCommitID(commit) {
		return false, nil
	}
	// unpacked at that commit: nothing to reset
	if h, err := gitrepo.ReadHead(dir); err == nil && h == commit {
		return true, nil
	}
	r, err := gitrepo.Open(dir)
	if err != nil || !r.InHistory(commit) {
		return false, nil // not a repository root: check says so
	}
	if err := r.ResetTo(commit); err != nil {
		return false, err
	}
	return true, nil
}

// shownName is a folder name of an uploaded ZIP as a report shows it: an
// engagement ID's characters only, else "?".
func shownName(s string) string {
	if s == "" || len(s) > 64 {
		return "?"
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return "?"
		}
	}
	return s
}

// countFindings counts engagements/<id>/findings/<dir>/finding.md in the
// restored folder.
func countFindings(dest string) int {
	n := 0
	engs, _ := os.ReadDir(filepath.Join(dest, "engagements"))
	for _, e := range engs {
		if !e.IsDir() {
			continue
		}
		dirs, _ := os.ReadDir(filepath.Join(dest, "engagements", e.Name(), "findings"))
		for _, d := range dirs {
			if !d.IsDir() {
				continue
			}
			if fi, err := os.Lstat(filepath.Join(dest, "engagements", e.Name(), "findings", d.Name(), "finding.md")); err == nil && fi.Mode().IsRegular() {
				n++
			}
		}
	}
	return n
}

// Verify is VerifyIn beside the ZIP, not in TMPDIR: the unpacked folder is
// about the size of the data folder, and the disk of the backups is sized for
// them, where a /tmp kept in memory often is not.
func Verify(zipPath string) (Report, error) {
	return VerifyIn(zipPath, filepath.Dir(zipPath))
}

// VerifyIn unpacks zipPath into a temporary folder in dir (yars-verify-*),
// verifies it and removes it.
func VerifyIn(zipPath, dir string) (Report, error) {
	tmp, err := os.MkdirTemp(dir, "yars-verify-")
	if err != nil {
		return Report{}, err
	}
	defer os.RemoveAll(tmp)
	return restore(zipPath, filepath.Join(tmp, "data"), tmp, nil)
}

// nameCheck is what a restore asks of the names in a ZIP. Write asks the same
// of each entry it puts in, so it makes no backup that a restore refuses for
// its names. What only several names show together, lay.refuse says at the end.
type nameCheck struct{ lay gitLayout }

// add checks the next entry.
func (c *nameCheck) add(entry string, mode fs.FileMode) error {
	if !plain(entry, mode) {
		return fmt.Errorf("%s: not a plain file inside the data folder", entry)
	}
	name := strings.TrimSuffix(entry, "/")
	// an older YARS put in what lay there: left out, whatever it is
	if leftOut(name) {
		return nil
	}
	c.lay.note(entry, mode.IsDir())
	// macOS and Windows open .GIT or GIT~1 as the .git beside it: hooks
	// and a config under such a name would be git's own there, out of
	// reach of the clean-up of .git
	if slices.ContainsFunc(strings.Split(name, "/"), gitAlias) {
		return fmt.Errorf("%s: a name macOS or Windows reads as .git", entry)
	}
	// a .git file names another folder as the repository
	if part, ok := gitPart(name); ok && len(part) == 0 && !mode.IsDir() {
		return fmt.Errorf("%s: .git must be a folder", entry)
	}
	if isMeta := name == metaEntry && !mode.IsDir(); name != dbEntry && !isMeta && Skip(name, true) {
		return fmt.Errorf("%s: not part of a backup", entry)
	}
	return nil
}

// plain reports whether a ZIP entry is a regular file or a folder whose
// name stays inside the folder it is unpacked into.
func plain(name string, m fs.FileMode) bool {
	if !m.IsRegular() && !m.IsDir() {
		return false
	}
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) || filepath.IsAbs(name) {
		return false
	}
	for _, seg := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		if seg == ".." || seg == "." || seg == "" {
			return false
		}
	}
	return true
}

// schemaIn reads the schema version of the database entry, copied to a
// temporary folder in dir ("" is TMPDIR): SQLite can leave a file beside a
// database it only reads, and dir can be the folder that is restored into.
func schemaIn(f *zip.File, dir string) (int, error) {
	folder, err := os.MkdirTemp(dir, "yars-restore-*")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(folder)
	tmp, err := os.Create(filepath.Join(folder, "yars.db"))
	if err != nil {
		return 0, err
	}
	rc, err := f.Open()
	if err != nil {
		tmp.Close()
		return 0, err
	}
	_, err = io.Copy(tmp, rc)
	rc.Close()
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	return db.SchemaOf(tmp.Name())
}

// maxGitConfig is the most a ZIP's git config is read for its settings.
const maxGitConfig = 1 << 20

// unpack writes every entry under dest, for the owner alone: folders 0700,
// files with the owner's bits of the ZIP's mode (so a script stays one) and
// none for the group or others, whatever the backed-up folder had. Of a git
// folder it leaves out the hooks and what points git to another folder
// (gitDropped) and writes the config again from its kept settings
// (gitconfig.go), so nothing unpacked makes git run a program or read
// objects that are not in the ZIP. It knows them by the names a
// case-insensitive file system reads (fold): HOOKS too. What no backup holds
// any more is left out (leftOut).
func unpack(files []*zip.File, dest string) error {
	for _, f := range files {
		if f.Name == metaEntry {
			continue // read by Restore; never a file of the data folder
		}
		if leftOut(strings.TrimSuffix(f.Name, "/")) {
			continue // not looked at by restoreZip either
		}
		target := filepath.Join(dest, filepath.FromSlash(path.Clean(f.Name)))
		part, inGit := gitPart(f.Name)
		if inGit && gitDropped(part) {
			continue
		}
		if inGit && gitConfigFile(part) && !f.Mode().IsDir() {
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			rc, err := f.Open()
			if err != nil {
				return fmt.Errorf("%s: %w", f.Name, err)
			}
			b, err := io.ReadAll(io.LimitReader(rc, maxGitConfig))
			rc.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", f.Name, err)
			}
			if err := os.WriteFile(target, cleanGitConfig(b), 0o600); err != nil {
				return err
			}
			continue
		}
		if f.Mode().IsDir() {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		perm := f.Mode().Perm()&0o700 | 0o600
		if f.Name == dbEntry || f.Name == ".yars/secret.key" || strings.HasPrefix(f.Name, evidenceDir+"/") || strings.HasPrefix(f.Name, issuedDir+"/") {
			perm = 0o600 // never executable
		}
		if err := extract(f, target, perm); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return nil
}

func extract(f *zip.File, target string, perm os.FileMode) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// check opens the restored database and checks every repository. It notes in
// rep the number of engagement repositories and what checkDatabase counts.
func check(dest string, rep *Report) error {
	if err := checkDatabase(filepath.Join(dest, filepath.FromSlash(dbEntry)), rep); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	main, err := gitrepo.Open(dest)
	if err != nil {
		return fmt.Errorf("main repository: %w", err)
	}
	if err := main.Fsck(); err != nil {
		return fmt.Errorf("main repository: %w", err)
	}
	ents, err := os.ReadDir(filepath.Join(dest, "engagements"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, e := range ents {
		dir := filepath.Join(dest, "engagements", e.Name())
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
			continue
		}
		r, err := gitrepo.Open(dir)
		if err == nil {
			err = r.Fsck()
		}
		if err != nil {
			return fmt.Errorf("engagements/%s: %w", e.Name(), err)
		}
		rep.Engagements++
	}
	return nil
}

// checkDatabase checks the restored database and ends every session in it:
// a session ended since the backup (a password change, a disabled account)
// would else be good again. It gives up the webhook deliveries that waited
// and starts the archive grace too. It notes in rep how many deliveries those
// were and the number of accounts with two-factor login.
func checkDatabase(path string, rep *Report) error {
	d, err := db.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	res, err := d.Check()
	if err != nil {
		return err
	}
	if res != "ok" {
		return fmt.Errorf("quick_check: %s", res)
	}
	if _, err := d.Exec("DELETE FROM sessions"); err != nil {
		return err
	}
	// the live server has delivered them since, or still will: a restored
	// folder that is only looked at must not send them a second time
	gone, err := d.Exec("UPDATE webhook_deliveries SET state = ?, error = 'given up by a restore', finished = ? WHERE state = ?",
		db.DeliveryFailed, time.Now().UTC().Format(time.RFC3339), db.DeliveryPending)
	if err != nil {
		return err
	}
	n, err := gone.RowsAffected()
	if err != nil {
		return err
	}
	rep.Deliveries = int(n)
	// somebody restores last year's backup to look at an engagement that the
	// retention deleted since: the first start does not delete it again
	if err := d.StartArchiveGrace(); err != nil {
		return err
	}
	rep.TwoFactor, err = d.TwoFactorCount()
	return err
}
