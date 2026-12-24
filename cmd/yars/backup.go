package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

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
func cmdBackup(args []string, out io.Writer) error {
	f := flag.NewFlagSet("backup", flag.ContinueOnError)
	data := dataFlag(f)
	withKey := f.Bool("key", false, "include .yars/secret.key (decrypts stored AI and personal keys, webhook secrets and the keys of two-factor login)")
	workDir := f.String("work", "", "an existing folder for the working copies (default: the folder of --out)")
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
	d, err := dataDB(r.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	part := *to + ".part"
	var last error
	for try := 0; try < backupTries; try++ {
		// a .part that exists belongs to another backup (or a crashed one)
		fh, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if os.IsExist(err) {
			return fmt.Errorf("%s exists: another yars backup is writing it; remove it if none is", part)
		}
		if err != nil {
			return err
		}
		n, err := writeBackup(fh, r.Dir, work, d, *withKey)
		var rep backup.Report
		if err == nil {
			rep, err = verifyBackup(part, work)
		}
		if err == nil && !rep.PointInTime {
			// a history rewritten while it was copied: its files and its
			// database would not be of one moment
			err = fmt.Errorf("the backup is not point-in-time (not reset: %s)", rep.NotReset)
		}
		if err != nil {
			os.Remove(part)
			if errors.Is(err, syscall.ENOSPC) || db.DiskFull(err) {
				// no server's write: a next try fills the disk again
				if *workDir != "" { // the error does not say which disk
					return fmt.Errorf("not enough free space in %s or %s: the backup needs room for the ZIP in the first and, while it is checked, about the size of the data folder in the second (%w)", filepath.Dir(*to), work, err)
				}
				return fmt.Errorf("not enough free space in %s: the backup needs room there for the ZIP and, while it is checked, about the size of the data folder (%w)", filepath.Dir(*to), err)
			}
			last = err
			continue
		}
		if err := place(part, *to); err != nil {
			return err
		}
		detail := "without key"
		if *withKey {
			detail = "with key"
		}
		d.Audit("cli", "backup", "", detail+" · "+byteSize(n))
		fmt.Fprintf(out, "wrote %s (%s, %s, %s)\n", *to, byteSize(n), count(rep.Engagements, "engagement"), count(rep.Findings, "finding"))
		return nil
	}
	return fmt.Errorf("could not take a consistent backup while the server is writing; try again (last try: %v)", last)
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
	fmt.Fprintf(out, "schema v%d\n%s\n%s\nsecret key: %s\npoint in time: %s\n", rep.Schema, count(rep.Engagements, "engagement"), count(rep.Findings, "finding"), key, pointInTime(rep))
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
