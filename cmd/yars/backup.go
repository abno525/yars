package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/abno525/yars/internal/backup"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/seal"
)

// backupTries is how often cmdBackup takes the backup again when Verify
// refuses it.
const backupTries = 3

// writeZip writes a backup's ZIP (a test replaces it).
var writeZip = backup.Write

// verifyBackup checks a backup file, unpacked in a folder (a test replaces
// it).
var verifyBackup = backup.VerifyIn

// linkFile puts the finished backup in place without replacing a file (a
// test replaces it).
var linkFile = os.Link

// cmdBackup writes a verified backup of the data folder: yars backup [--data
// dir] [--key] [--work dir] --out file.zip. It takes no locks, so it works
// while the server runs: a backup that a commit landing meanwhile made
// inconsistent fails Verify and is taken again, and so is one whose check
// could not reset a repository to the commit recorded with the database. The
// working copies (the database's, and the ZIP unpacked for its check) are in
// the --work folder, else beside --out.
//
// When the server has backup keys the file is encrypted to them, whatever its
// name is. The ZIP itself is then a working copy too, and without --work they
// are all in the data folder (backup.WorkDir).
func cmdBackup(args []string, out io.Writer) error {
	f := flag.NewFlagSet("backup", flag.ContinueOnError)
	data := dataFlag(f)
	withKey := f.Bool("key", false, "include .yars/secret.key (decrypts stored AI and personal keys, webhook secrets and the keys of two-factor login)")
	workDir := f.String("work", "", "an existing folder for the working copies (default: the folder of --out; "+backup.WorkDir+" in the data folder when backups are encrypted)")
	to := f.String("out", "", "the ZIP file to write (must not exist)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *to == "" || f.NArg() != 0 {
		return fmt.Errorf("usage: yars backup [--data <dir>] [--key] [--work <dir>] --out <file.zip>")
	}
	if _, err := os.Lstat(*to); err == nil {
		return fmt.Errorf("%s exists already", *to)
	}
	work := filepath.Dir(*to)
	if flagGiven(f, "work") {
		work = *workDir
		if work == "" { // a variable that is not set: not beside --out unasked
			return errors.New("--work is empty: name an existing folder")
		}
		if fi, err := os.Stat(work); err != nil || !fi.IsDir() {
			return fmt.Errorf("--work %s: not a folder", work)
		}
	}
	r, err := openServerData(f, *data)
	if err != nil {
		return err
	}
	if inside(*to, r.Dir) {
		return fmt.Errorf("%s is inside the data folder %s; write the backup elsewhere", *to, r.Dir)
	}
	// asked for a file in it: inside looks at the folder a file is in
	if *workDir != "" && inside(filepath.Join(work, "x"), r.Dir) {
		return fmt.Errorf("--work %s is in the data folder %s; the backup would hold its own working copies", work, r.Dir)
	}
	d, err := commandDB(r.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// asked once, before anything is written: one that does not read ends the
	// command, and the backup is never plain by accident
	keys, err := backup.Recipients(d)
	if err != nil {
		return err
	}
	dropKilled(r.Dir)
	var n int64
	var rep backup.Report
	if len(keys) == 0 {
		part := *to + ".part"
		if n, rep, err = takeBackup(part, r.Dir, work, d, *withKey); err == nil {
			err = place(part, *to)
		}
	} else {
		if *workDir == "" { // beside --out would be clear text on the disk of the backups
			work = filepath.Join(r.Dir, filepath.FromSlash(backup.WorkDir))
			if err := os.MkdirAll(work, 0o700); err != nil {
				return err
			}
		}
		n, rep, err = encryptedBackup(*to, r.Dir, work, d, *withKey, keys)
	}
	if errors.Is(err, syscall.ENOSPC) || db.DiskFull(err) {
		// the error does not say which disk: both are named when there are two
		switch folder := filepath.Dir(*to); {
		case len(keys) > 0:
			return fmt.Errorf("not enough free space in %s or %s: the backup needs room for the encrypted file in the first and, while it is made, for the ZIP and about the size of the data folder in the second (%w)", folder, work, err)
		case *workDir != "":
			return fmt.Errorf("not enough free space in %s or %s: the backup needs room for the ZIP in the first and, while it is checked, about the size of the data folder in the second (%w)", folder, work, err)
		default:
			return fmt.Errorf("not enough free space in %s: the backup needs room there for the ZIP and, while it is checked, about the size of the data folder (%w)", folder, err)
		}
	}
	if err != nil {
		return err
	}
	detail, kind, encrypted := "without key", "plain", ""
	if *withKey {
		detail = "with key"
	}
	if len(keys) > 0 {
		kind, encrypted = "encrypted", "encrypted to "+count(len(keys), "key")+", "
	}
	d.AuditLogged(termLogger(), "cli", "backup", "", detail+" · "+byteSize(n)+" · "+kind)
	fmt.Fprintf(out, "wrote %s (%s, %s%s, %s)\n", *to, byteSize(n), encrypted, count(rep.Engagements, "engagement"), count(rep.Findings, "finding"))
	return nil
}

// newPart makes the file a backup is written to before it is put in place. One
// that exists belongs to another backup (or a crashed one).
func newPart(file string) (*os.File, error) {
	fh, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return nil, fmt.Errorf("%s exists: another yars backup is writing it; remove it if none is", file)
	}
	return fh, err
}

// takeBackup writes a plain backup of dataDir to file, which must not exist,
// and checks it, both with their working copies in work. One that does not
// verify is taken again. It returns the ZIP's size and what it holds; after an
// error there is no file. A writing server fails the tries in different ways
// or with backup.ErrMeanwhile: any other reason that all of them have is a
// fault that stays, and the error says it.
func takeBackup(file, dataDir, work string, d *db.DB, withKey bool) (int64, backup.Report, error) {
	var last error
	same := true // as far as it was tried
	for try := range backupTries {
		fh, err := newPart(file)
		if err != nil {
			return 0, backup.Report{}, err
		}
		n, err := writeBackup(fh, dataDir, work, d, withKey)
		var rep backup.Report
		if err == nil {
			rep, err = verifyBackup(file, work)
		}
		if err == nil && !rep.PointInTime {
			// a history rewritten while it was copied: its files and its
			// database would not be of one moment
			err = fmt.Errorf("the backup is not point-in-time (not reset: %s)", rep.NotReset)
		}
		if err == nil {
			return n, rep, nil
		}
		os.Remove(file)
		if errors.Is(err, syscall.ENOSPC) || db.DiskFull(err) {
			return 0, rep, err // no server's write: a next try fills the disk again
		}
		same = same && !errors.Is(err, backup.ErrMeanwhile) && (try == 0 || reason(err) == reason(last))
		last = err
	}
	if same {
		return 0, backup.Report{}, fmt.Errorf("could not take a consistent backup: %d tries failed for the same reason: %v", backupTries, last)
	}
	return 0, backup.Report{}, fmt.Errorf("could not take a consistent backup while the server is writing; try again (last try: %v)", last)
}

// workFolders are the names of a try's own folders, another number each time.
var workFolders = regexp.MustCompile(`yars-(backup|verify|restore)-[0-9]+`)

// reason is why a try failed, the same text for the same reason.
func reason(err error) string { return workFolders.ReplaceAllString(err.Error(), "") }

// encryptedBackup writes a backup of dataDir to the file at to, encrypted to
// keys, and returns that file's size and what the backup holds. Everything in
// clear text (the database's copy, the ZIP, its check) is in a folder of this
// run's own in work and gone with it. The check is of the ZIP before it is
// encrypted: the server has no key that opens the file.
func encryptedBackup(to, dataDir, work string, d *db.DB, withKey bool, keys []seal.Recipient) (int64, backup.Report, error) {
	// first: it claims the name, so a second run for it stops now and not
	// after the long work
	part := to + ".part"
	fh, err := newPart(part)
	if err != nil {
		return 0, backup.Report{}, err
	}
	n, rep, err := sealBackup(fh, dataDir, work, d, withKey, keys)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(part)
		return 0, rep, err
	}
	return n, rep, place(part, to)
}

// sealBackup takes a backup in a folder of its own in work and writes it,
// encrypted, to fh.
func sealBackup(fh *os.File, dataDir, work string, d *db.DB, withKey bool, keys []seal.Recipient) (int64, backup.Report, error) {
	run, err := os.MkdirTemp(work, runPrefix)
	if err != nil {
		return 0, backup.Report{}, err
	}
	defer os.RemoveAll(run)
	file := filepath.Join(run, "backup.zip")
	_, rep, err := takeBackup(file, dataDir, run, d, withKey)
	if err != nil {
		return 0, rep, err
	}
	in, err := os.Open(file)
	if err != nil {
		return 0, rep, err
	}
	defer in.Close()
	w, err := seal.NewWriter(fh, keys)
	if err != nil {
		return 0, rep, err
	}
	if _, err := io.Copy(w, in); err != nil {
		return 0, rep, err
	}
	if err := w.Close(); err != nil { // writes the last piece
		return 0, rep, err
	}
	fi, err := fh.Stat()
	if err != nil {
		return 0, rep, err
	}
	return fi.Size(), rep, nil
}

const (
	runPrefix = "yars-backup-" // the folders of encryptedBackup
	killedAge = 48 * time.Hour // no backup runs that long
)

// dropKilled removes the folders that killed backups left in the data folder's
// own work folder: a job that is killed every night would fill the live
// server's disk. A younger one may be of a backup that runs now. A folder that
// cannot be removed fails no backup.
func dropKilled(dataDir string) {
	work := filepath.Join(dataDir, filepath.FromSlash(backup.WorkDir))
	ents, _ := os.ReadDir(work) // most servers have none
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), runPrefix) {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > killedAge {
			os.RemoveAll(filepath.Join(work, e.Name()))
		}
	}
}

// place puts the verified part file at to without replacing a file there:
// a hard link, or where the file system has none, a rename after looking
// again. The part file is gone afterwards.
func place(part, to string) error {
	err := linkFile(part, to)
	if err == nil || os.IsExist(err) {
		os.Remove(part)
		if err != nil {
			return fmt.Errorf("%s exists already", to)
		}
		return nil
	}
	if _, lerr := os.Lstat(to); lerr == nil {
		os.Remove(part)
		return fmt.Errorf("%s exists already", to)
	}
	if err := os.Rename(part, to); err != nil {
		os.Remove(part)
		return err
	}
	return nil
}

// inside reports whether file would be written inside dir (both resolved,
// links followed).
func inside(file, dir string) bool {
	parent, err := filepath.Abs(filepath.Dir(file))
	if err != nil {
		return false
	}
	if p, err := filepath.EvalSymlinks(parent); err == nil {
		parent = p
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	if p, err := filepath.EvalSymlinks(root); err == nil {
		root = p
	}
	return parent == root || strings.HasPrefix(parent, root+string(filepath.Separator))
}

// writeBackup writes a backup of dir to fh, without locks, and closes it.
// The database's copy is taken in work, as the check unpacks there: nothing
// goes to TMPDIR.
func writeBackup(fh *os.File, dir, work string, d *db.DB, withKey bool) (int64, error) {
	n, err := writeZip(fh, dir, d, nil, backup.Options{WithKey: withKey, TempDir: work})
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// cmdRestore turns a backup into a new data folder and checks it: yars
// restore --from file.zip [--backup-key file] --data newdir. --data is never
// defaulted: a restore never writes into a folder in use. An encrypted backup
// needs the file of a key it was encrypted to; a plain one restores with and
// without one.
func cmdRestore(args []string, out io.Writer) error {
	f := flag.NewFlagSet("restore", flag.ContinueOnError)
	from := f.String("from", "", "the backup ZIP, encrypted or not")
	keyFile := f.String("backup-key", "", "the key file that opens an encrypted backup (yars keygen makes one)")
	data := f.String("data", "", "the new data folder (missing or empty)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *from == "" || *data == "" || f.NArg() != 0 {
		return fmt.Errorf("usage: yars restore --from <file.zip> [--backup-key <file>] --data <new dir>")
	}
	var keys []seal.Identity
	if flagGiven(f, "backup-key") {
		if *keyFile == "" { // a variable that is not set
			return errors.New("--backup-key is empty: name the key file")
		}
		var err error
		if keys, err = readBackupKeys(*keyFile); err != nil {
			return err
		}
	}
	rep, err := backup.RestoreSealed(*from, *data, keys)
	switch {
	case errors.Is(err, backup.ErrEncrypted):
		return errors.New("the backup is encrypted; give --backup-key")
	case errors.Is(err, backup.ErrNoKey):
		return fmt.Errorf("no key in %s opens this backup, or its header is damaged", *keyFile)
	case errors.Is(err, seal.ErrDamaged):
		return errors.New("the backup is cut short or changed")
	case err != nil:
		return err
	}
	key := "no"
	if rep.HasKey {
		key = "yes"
	}
	schema := fmt.Sprintf("schema v%d", rep.Schema)
	if rep.Schema != db.SchemaVersion { // an older yars does not open it now
		schema += fmt.Sprintf(", migrated to v%d", db.SchemaVersion)
	}
	fmt.Fprintf(out, "%s\n%s\n%s\nsecret key: %s\npoint in time: %s\n", schema, count(rep.Engagements, "engagement"), count(rep.Findings, "finding"), key, pointInTime(rep))
	switch n := rep.Deliveries; {
	case n == 1:
		fmt.Fprintln(out, "webhooks: 1 waiting delivery given up")
	case n > 1:
		fmt.Fprintf(out, "webhooks: %d waiting deliveries given up\n", n)
	}
	if !rep.HasKey {
		fmt.Fprintln(out, "stored AI and personal keys must be entered again; delete the webhooks and add them again (their secrets cannot be read)")
		if n := rep.TwoFactor; n > 0 {
			need := " need"
			if n == 1 {
				need = " needs"
			}
			fmt.Fprintf(out, "two-factor login: %s%s a recovery code, or yars 2fa --data %s <user> off\n", count(n, "account"), need, *data)
		}
	}
	fmt.Fprintf(out, "next: yars serve --data %s\n", *data)
	return nil
}

// readBackupKeys reads the keys of a key file.
func readBackupKeys(file string) ([]seal.Identity, error) {
	fh, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	keys, err := seal.ParseIdentities(fh)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return keys, nil
}

// pointInTime is the restore's line on whether the files and the database
// are of one moment: "yes", or "no" and why.
func pointInTime(rep backup.Report) string {
	switch {
	case rep.PointInTime:
		return "yes"
	case rep.NotReset == "":
		return "no (the backup records no commits)"
	}
	return "no (not reset: " + rep.NotReset + ")"
}

// count is "1 finding", "2 findings".
func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

// byteSize shows a byte count as the website's audit lines do: B, KB, MB, GB.
func byteSize(n int64) string {
	switch {
	case n < 1024:
		return strconv.FormatInt(n, 10) + " B"
	case n < 1<<20:
		return strconv.FormatFloat(float64(n)/1024, 'f', 1, 64) + " KB"
	case n < 1<<30:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MB"
	default:
		return strconv.FormatFloat(float64(n)/(1<<30), 'f', 1, 64) + " GB"
	}
}
