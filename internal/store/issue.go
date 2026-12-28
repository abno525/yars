package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// An issued report is a version of an engagement's report as it was sent: a
// row in the database (db.ReportIssue) and the exact file, in
// .yars/issued/<engagement>/<version>.pdf or .docx. The file is the record. It
// is not made again from the row's commit: a brand, the structure and the names
// of severities are not part of that commit.

// The statuses of an issued report.
const (
	IssueDraft = "draft"
	IssueFinal = "final"
)

var (
	ErrIssueTaken     = db.ErrIssueTaken
	ErrIssueNotNewest = db.ErrIssueNotNewest
	// ErrIssueChanged: the file on disk is not the one that was issued.
	ErrIssueChanged = errors.New("the stored file is missing or was changed")
	// ErrIssueStale: the document control table in the file is not that of the
	// versions there are now.
	ErrIssueStale = errors.New("another version was issued or removed meanwhile; issue again")
	// ErrIssueReport: the file is no longer the report.
	ErrIssueReport = errors.New("the report changed while the file was made; issue again")
)

// issueVersionRe is a version's shape: two numbers.
var issueVersionRe = regexp.MustCompile(`^\d+\.\d+$`)

// NextIssue is the two versions that may follow last ("" for none): the next
// draft and the next final. Drafts count up from 0.1 until the first final,
// 1.0; after it both count on from there. Nothing follows a last that is no
// version.
func NextIssue(last string) (draft, final string) {
	if last == "" {
		return "0.1", "1.0"
	}
	if !issueVersionRe.MatchString(last) {
		return "", ""
	}
	a, b, _ := strings.Cut(last, ".")
	major, err := strconv.Atoi(a)
	minor, err2 := strconv.Atoi(b)
	if err != nil || err2 != nil {
		return "", ""
	}
	next := fmt.Sprintf("%d.%d", major, minor+1)
	if major == 0 {
		return next, "1.0"
	}
	return next, next
}

// CheckNextIssue refuses a version and status that cannot follow is, the
// issued versions newest first: ErrIssueTaken for one that is there, else
// ErrInvalidValue.
func CheckNextIssue(is []db.ReportIssue, version, status string) error {
	if slices.ContainsFunc(is, func(r db.ReportIssue) bool { return r.Version == version }) {
		return ErrIssueTaken
	}
	draft, final := NextIssue(NewestIssue(is).Version)
	if next := map[string]string{IssueDraft: draft, IssueFinal: final}[status]; next == "" || version != next {
		return fmt.Errorf("%w: version %s %s is not the next one", ErrInvalidValue, version, status)
	}
	return nil
}

// NewestIssue is the first of is, which has the newest version first (the zero
// value for none).
func NewestIssue(is []db.ReportIssue) db.ReportIssue {
	if len(is) == 0 {
		return db.ReportIssue{}
	}
	return is[0]
}

// IssueNote is the line on what changed as it is printed and stored: cleaned
// and held to one line of 1–200 characters, as a title.
func IssueNote(note string) (string, error) {
	note = CleanTitle(note)
	if CheckTitle(note) != nil {
		return "", errIssueNote
	}
	return note, nil
}

var errIssueNote = fmt.Errorf("%w: the change must be one line of 1–200 characters", ErrInvalidValue)

// issuedRoot is the data-dir path of the folder with every engagement's
// issued reports.
const issuedRoot = ".yars/issued"

// issuedDir is the data-dir path of the engagement's issued reports; "" for
// an ID that is not plain.
func issuedDir(engID string) string {
	if !ValidID(engID) {
		return ""
	}
	return path.Join(issuedRoot, engID)
}

// issuedExts are the kinds of file a version can be: a PDF or a Word file.
var issuedExts = []string{".pdf", ".docx"}

// issuedPath is the data-dir path of an issued version, <version>.pdf or
// .docx: its extension is that of filename. Every path to an issued report is
// made here, and only from plain names: a row can come from an uploaded backup.
func issuedPath(engID, version, filename string) (string, error) {
	dir, ext := issuedDir(engID), path.Ext(filename)
	if dir == "" || !issueVersionRe.MatchString(version) || !ValidID(filename) || !slices.Contains(issuedExts, ext) {
		return "", fmt.Errorf("%w: not an issued report", ErrInvalidValue)
	}
	return path.Join(dir, version+ext), nil
}

// NewIssue is a version of a report to keep. Findings is the IDs of its
// findings in the order Data prints them: the place of one is its number
// there, and nothing here checks it. Refs is the same findings, in any order,
// as they were read for Data: one that may not leave any more refuses the issue
// (nil: no check). Withdrawn is the withdrawn findings that Data lists, read as
// Refs: one that is not withdrawn any more, or as something else, refuses it
// too. At is the row's time, the one the document
// control table in Data prints; After the ID of the newest version in that table
// (0 for none): a number can be removed and issued again, an ID is used once.
// Fresh runs under the engagement's lock, where no commit can come in between;
// its error refuses the issue (nil: no check).
type NewIssue struct {
	Eng, Version, Status, Note, Commit, Filename string
	Findings                                     []string
	Refs, Withdrawn                              []FindingRef
	Data                                         []byte
	At                                           time.Time
	After                                        int64
	Fresh                                        func() error
}

var (
	errIssue       = &workflow.Denied{Reason: "only a director or a lead of this engagement can issue a report"}
	errRemoveIssue = &workflow.Denied{Reason: "only a director or a lead can remove an issued report"}
)

// AddIssue keeps a version of an engagement's report as u (directors): the
// file first, then its row, so a row never lacks its file. It is not written
// inside the transaction, which would keep every other writer of the database
// waiting for it. A stop in between leaves a file without a row; the next
// issue of that version, in either format, replaces it. ctx ends the wait for
// the engagement's lock, with ctx's error; what is begun is finished.
func (s *Store) AddIssue(ctx context.Context, n NewIssue, u config.User) (db.ReportIssue, error) {
	var none db.ReportIssue
	if !workflow.AtLeast(s.In(u, n.Eng), "director") {
		return none, errIssue
	}
	if s.db == nil {
		return none, ErrNoDB
	}
	rel, err := issuedPath(n.Eng, n.Version, n.Filename)
	if err != nil {
		return none, err
	}
	// the file prints the line as it is given here: it is not cleaned now
	if note, err := IssueNote(n.Note); err != nil || note != n.Note {
		return none, errIssueNote
	}
	findings, err := json.Marshal(append([]string{}, n.Findings...))
	if err != nil {
		return none, err
	}
	sum := sha256.Sum256(n.Data)
	row := db.ReportIssue{Eng: n.Eng, Version: n.Version, Status: n.Status, TS: n.At.UTC().Format(time.RFC3339), By: u.Username, Note: n.Note,
		Findings: string(findings), Commit: n.Commit, SHA256: hex.EncodeToString(sum[:]), Filename: n.Filename, Size: int64(len(n.Data))}

	unlock, err := s.LockEngagementContext(ctx, n.Eng)
	if err != nil {
		return none, err
	}
	defer unlock()
	if _, err := s.Engagement(n.Eng); err != nil {
		return none, err
	}
	if err := s.writable(n.Eng); err != nil { // under the lock, as Archive
		return none, err
	}
	is, err := s.db.Issues(n.Eng)
	if err != nil {
		return none, err
	}
	err = CheckNextIssue(is, n.Version, n.Status)
	if NewestIssue(is).ID != n.After && !errors.Is(err, ErrIssueTaken) {
		err = ErrIssueStale
	}
	if err != nil {
		return none, err
	}
	if n.Fresh != nil {
		if err := n.Fresh(); err != nil {
			return none, err
		}
	}
	// after Fresh, whose refusal has the caller's own words for it
	if err := s.leadsNow(u, n.Eng, errIssue); err != nil {
		return none, err
	}
	if err := s.root.MkdirAll(issuedDir(n.Eng), 0o700); err != nil {
		return none, fmt.Errorf("the issued report is not stored: %w", pathless(err))
	}
	if err := s.writeSynced(rel, n.Data); err != nil {
		return none, fmt.Errorf("the issued report is not stored: %w", pathless(err))
	}
	err = s.db.TxFor(n.Eng, func(tx *db.Tx) (err error) {
		if err := archivedIn(tx, n.Eng); err != nil {
			return err
		}
		for _, ref := range n.Refs {
			if err := sameState(tx, n.Eng, ref); err != nil {
				return err
			}
		}
		for _, ref := range n.Withdrawn {
			if err := sameWithdrawal(tx, n.Eng, ref); err != nil {
				return err
			}
		}
		row, err = tx.AddIssue(row)
		return err
	})
	if err != nil {
		s.dropNewIssue(n.Eng, n.Version, rel)
		return none, err
	}
	s.dropOtherIssued(n.Eng, n.Version, rel)
	return row, nil
}

// sameState refuses the issue of a report with ref, as it was read for it,
// when the finding is no longer complete or reported: no commit shows that.
// Such a change takes no lock, so it asks inside the transaction that adds the
// row. A changed retest result is a commit.
func sameState(tx *db.Tx, eng string, ref FindingRef) error {
	st, err := tx.State(eng, ref.F.Meta.ID)
	if err != nil {
		return err
	}
	if !Approved(st, ref.Full) {
		return ErrIssueReport
	}
	return nil
}

// sameWithdrawal refuses the issue of a report that lists ref, as it was read
// for it, when the finding is no longer withdrawn, or as another type or a
// duplicate of another finding. It asks where sameState does, for its reason.
func sameWithdrawal(tx *db.Tx, eng string, ref FindingRef) error {
	st, err := tx.State(eng, ref.F.Meta.ID)
	if err != nil {
		return err
	}
	typ, dup := "", ""
	if w := ref.F.Meta.Withdrawn; w != nil {
		typ, dup = w.Type, w.DuplicateOf
	}
	if st.Status != workflow.Withdrawn || st.WithdrawnType != typ || st.WithdrawnDup != dup {
		return ErrIssueReport
	}
	return nil
}

// dropNewIssue removes the file of a version whose row was not added. It
// stays when the row is there all the same, and when the database does not
// say. It runs under the engagement's lock.
func (s *Store) dropNewIssue(eng, version, rel string) {
	if _, ok, err := s.db.Issue(eng, version); err != nil || ok {
		return
	}
	if err := s.root.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.Log().Error("issue: the file of a report that was not issued is not removed", "eng", eng, "version", version, "err", pathless(err))
	}
}

// dropOtherIssued removes the file of a version just issued as rel that a stop
// left in the other format: it has no row. It runs under the engagement's lock.
func (s *Store) dropOtherIssued(eng, version, rel string) {
	for _, ext := range issuedExts {
		other := path.Join(issuedDir(eng), version+ext)
		if other == rel {
			continue
		}
		if err := s.root.Remove(other); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.Log().Error("issue: the file of a report that was not issued is not removed", "eng", eng, "version", version, "err", pathless(err))
		}
	}
}

// issued is the row of an issued version and the path of its file. Those of an
// engagement whose folder was deleted are not found, as the engagement.
func (s *Store) issued(eng, version string) (r db.ReportIssue, rel string, err error) {
	if s.db == nil {
		return r, "", ErrNoDB
	}
	if s.rootErr != nil {
		return r, "", s.rootErr
	}
	if _, err := issuedPath(eng, version, "report.pdf"); err != nil { // the names asked for
		return r, "", err
	}
	if _, err := s.Engagement(eng); err != nil {
		return r, "", err
	}
	r, ok, err := s.db.Issue(eng, version)
	if err != nil {
		return r, "", err
	}
	if !ok {
		return r, "", ErrNotFound
	}
	rel, err = issuedPath(r.Eng, r.Version, r.Filename)
	return r, rel, err
}

// IssueFile returns an issued version with its file, which is the one that
// was issued, to the byte, or ErrIssueChanged.
func (s *Store) IssueFile(eng, version string) (db.ReportIssue, []byte, error) {
	r, rel, err := s.issued(eng, version)
	if err != nil {
		return r, nil, err
	}
	fi, err := s.root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) || err == nil && (!fi.Mode().IsRegular() || fi.Size() != r.Size) {
		return r, nil, ErrIssueChanged
	}
	var b []byte
	if err == nil {
		b, err = s.readFile(rel)
	}
	if err != nil {
		return r, nil, fmt.Errorf("the issued report is not read: %w", pathless(err))
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != r.SHA256 {
		return r, nil, ErrIssueChanged
	}
	return r, b, nil
}

// RemoveIssue takes an issued version back as u (directors): the newest one
// only, not on an archived engagement. The row goes first, so a stop in
// between leaves a file without a row, as in AddIssue. The engagement's lock
// keeps it from the file of an issue that is under way.
func (s *Store) RemoveIssue(eng, version string, u config.User) error {
	if !workflow.AtLeast(s.In(u, eng), "director") {
		return errRemoveIssue
	}
	if issuedDir(eng) != "" { // no lock is made for a name that is none
		unlock := s.LockEngagement(eng)
		defer unlock()
		if err := s.leadsNow(u, eng, errRemoveIssue); err != nil {
			return err
		}
	}
	r, rel, err := s.issued(eng, version)
	if err != nil {
		return err
	}
	if err := s.db.TxFor(eng, func(tx *db.Tx) error {
		if err := archivedIn(tx, eng); err != nil {
			return err
		}
		return tx.DropIssue(eng, version)
	}); err != nil {
		return err
	}
	gone := s.root.Remove(rel)
	if err := s.db.Audit(u.Username, "export.issue.remove", eng, r.Version+" "+r.Status); err != nil {
		return fmt.Errorf("the version is removed, but the audit log does not have it: %w", err)
	}
	if gone != nil && !errors.Is(gone, fs.ErrNotExist) {
		return fmt.Errorf("the version is removed, but its file is not: %w", pathless(gone))
	}
	return nil
}

// CheckIssued holds the files of every issued report against the rows in d
// and returns a line for each that does not fit. It reads each file once and
// changes nothing. The files are listed before the rows are read: a report
// issued meanwhile has both by then. The rows of an engagement whose folder and
// issued reports somebody removed by hand are no problem: they stay until
// another engagement gets its ID, as its other rows do. Neither is what a
// deletion under way has left of its engagement: the deleted ones are read
// last.
func CheckIssued(dataDir string, d *db.DB) ([]string, error) {
	files, err := issuedFiles(dataDir)
	if err != nil {
		return nil, fmt.Errorf("the issued reports are not read: %w", pathless(err))
	}
	rows, ok, err := d.AllIssues()
	if err != nil || !ok {
		return nil, err
	}
	type fault struct{ eng, line string }
	var faults []fault
	for _, r := range rows {
		rel, err := issuedPath(r.Eng, r.Version, r.Filename)
		if err == nil {
			file := strings.TrimPrefix(rel, issuedRoot+"/")
			files = slices.DeleteFunc(files, func(f string) bool { return f == file })
			err = checkIssuedFile(filepath.Join(dataDir, filepath.FromSlash(rel)), r)
		}
		if errors.Is(err, errIssueGone) {
			if _, serr := os.Stat(filepath.Join(dataDir, "engagements", r.Eng)); errors.Is(serr, fs.ErrNotExist) {
				continue
			}
		}
		if err != nil {
			faults = append(faults, fault{r.Eng, "issued report " + r.Eng + " " + r.Version + ": " + err.Error()})
		}
	}
	for _, f := range files {
		eng, _, _ := strings.Cut(f, "/")
		faults = append(faults, fault{eng, "issued report " + f + " has no record"})
	}
	gone, err := d.DeletedIDs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range faults {
		if !gone[f.eng] {
			out = append(out, f.line)
		}
	}
	return out, nil
}

// issuedFiles lists the files in .yars/issued as <engagement>/<file>, without
// those a crash left half written. A data folder that never had an issued
// report has no such folder.
func issuedFiles(dataDir string) ([]string, error) {
	root := filepath.Join(dataDir, filepath.FromSlash(issuedRoot))
	engs, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range engs {
		if !e.IsDir() {
			out = append(out, e.Name())
			continue
		}
		files, err := os.ReadDir(filepath.Join(root, e.Name()))
		if err != nil && !errors.Is(err, fs.ErrNotExist) { // removed since it was listed
			return nil, err
		}
		for _, f := range files {
			if !strings.HasSuffix(f.Name(), tmpSuffix) {
				out = append(out, e.Name()+"/"+f.Name())
			}
		}
	}
	return out, nil
}

var errIssueGone = errors.New("the file is missing")

// checkIssuedFile says what is wrong with the file at p of the version r.
func checkIssuedFile(p string, r db.ReportIssue) error {
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errIssueGone
	case err != nil:
		return fmt.Errorf("the file is not read: %w", pathless(err))
	case !fi.Mode().IsRegular() || fi.Size() != r.Size:
		return errors.New("the file was changed")
	}
	f, err := os.Open(p)
	if err != nil {
		return fmt.Errorf("the file is not read: %w", pathless(err))
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("the file is not read: %w", pathless(err))
	}
	if hex.EncodeToString(h.Sum(nil)) != r.SHA256 {
		return errors.New("the file was changed")
	}
	return nil
}

// dropIssued removes the issued reports of an engagement that is not there
// (yet): a new one with the ID of a deleted one does not get its files.
func (s *Store) dropIssued(engID string) error {
	if err := s.root.RemoveAll(issuedDir(engID)); err != nil {
		return fmt.Errorf("the issued reports of a deleted engagement %s are not removed: %w", engID, pathless(err))
	}
	return nil
}
