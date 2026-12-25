package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/scan"
	"github.com/abno525/yars/internal/workflow"
)

// Scanners' files: their issues are kept in the database, per engagement, and
// become findings one by one, each with every asset. An issue is linked to the
// folder of its finding, never to the number: before numbers were kept, that of
// a draft deleted over git went to the next finding, which is another issue's.
// A link to a folder that is gone counts as none, so a stop between a finding's
// commit and its link needs no repair.

// MaxScanPick is how many issues one press takes: each is a commit.
const MaxScanPick = 50

// A draft takes at most maxScanAssets assets with maxScanAssetText bytes of
// host, URL, port and note, and its file is at most maxScanDraft bytes: the
// clones' pre-commit check takes no larger one (gitserve.LintMaxBody).
// The texts of several issues in one draft are at most maxScanMerge bytes: an
// editor's Save takes no more of a section by far.
const (
	maxScanAssets    = 5000
	maxScanAssetText = 512 << 10
	maxScanDraft     = 1 << 20
	maxScanMerge     = 500 << 10
)

// maxScans is how many files are read at a time: each can hold some hundred
// MB for a short time.
const maxScans = 2

// ErrScanBusy: maxScans files are being read.
var ErrScanBusy = errors.New("two imports are running; try again")

// ErrScanNotNewest: only the newest import can be removed.
var ErrScanNotNewest = db.ErrScanNotNewest

type (
	ScanIssue  = db.ScanIssue
	ScanImport = db.ScanImport
)

// ScanTaken is the outcome for one ticked issue.
type ScanTaken struct {
	ID  int64
	Ref string // the finding's folder, or the lead (L-012)
	Err error  // why it was skipped
}

// ScanPickError is why issue ID cannot be in one draft with others. The title is
// the scanner's text ("" = no such issue), the reason is YARS's own. It is a
// workflow.Denied with both.
type ScanPickError struct {
	ID            int64
	Title, Reason string
}

func (e *ScanPickError) Error() string {
	if e.Title == "" {
		return e.Reason
	}
	return e.Title + ": " + e.Reason
}

func (e *ScanPickError) Unwrap() error { return &workflow.Denied{Reason: e.Error()} }

// scanLocks are the engagements' scan locks (scanLock) and the count of the
// files being read.
type scanLocks struct {
	eng     sync.Map     // *sync.Mutex by engagement; none is ever removed: there would be a second one
	reading atomic.Int32 // at most maxScans
}

// engagement returns the scan lock of an engagement.
func (l *scanLocks) engagement(id string) *sync.Mutex {
	mu, _ := l.eng.LoadOrStore(id, &sync.Mutex{})
	return mu.(*sync.Mutex)
}

// scanLock takes the lock of eng's scan rows: an import's write, its removal
// and a pick each hold it, so no issue is taken twice and none gets or loses
// assets while it is.
func (s *Store) scanLock(eng string) (unlock func()) {
	mu := s.scans.engagement(eng)
	mu.Lock()
	return mu.Unlock
}

// scanFileName is the name of a file as the list shows it: without its
// folder, on one line.
func scanFileName(name string) string {
	name = scan.Line(path.Base(strings.ReplaceAll(name, `\`, "/")), 200)
	if strings.Trim(name, "./") == "" {
		return "—"
	}
	return name
}

// countReader counts what is read.
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// ImportScan reads a scanner's file, as u, and adds what is new in it to
// eng's issues; no finding changes. still (nil: not asked) is asked once the
// file is read, which can take long: u as it is by then, or why it may not go
// on, which ends the import. A file that is refused is a *scan.Error, and
// nothing of it is kept.
func (s *Store) ImportScan(ctx context.Context, eng, file string, r io.Reader, u config.User, still func() (config.User, error)) (ScanImport, error) {
	if err := s.board(eng); err != nil {
		return ScanImport{}, err
	}
	if err := s.writable(eng); err != nil {
		return ScanImport{}, err
	}
	in := &countReader{r: r}
	start := time.Now()
	im, err := s.importScan(ctx, eng, file, in, u, still)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		// without the reason: it can be of the file
		s.Log().Info("scan refused", "eng", eng, "user", u.Username, "bytes", in.n, "ms", ms)
		return ScanImport{}, err
	}
	s.Log().Info("scan imported", "eng", eng, "user", u.Username, "tool", scanKind(im), "issues", im.Issues, "assets", im.Assets, "bytes", in.n, "ms", ms)
	s.scanAudit(u, "eng.scan_import", im)
	return im, nil
}

func (s *Store) importScan(ctx context.Context, eng, file string, in *countReader, u config.User, still func() (config.User, error)) (ScanImport, error) {
	defer s.scans.reading.Add(-1)
	if s.scans.reading.Add(1) > maxScans {
		return ScanImport{}, ErrScanBusy
	}
	res, err := scan.Read(ctx, in)
	if err != nil {
		return ScanImport{}, err
	}
	if still != nil {
		if u, err = still(); err != nil {
			return ScanImport{}, err
		}
	}
	defer s.scanLock(eng)()
	im, err := s.db.AddScan(eng, u.Username, scanFileName(file), in.n, res)
	if err != nil {
		return im, boardErr(err)
	}
	// the import is done: without the links its issues read new
	if err := s.linkRetest(eng, res, u); err != nil {
		s.Log().Error("scan: the issues of a retest are not linked to its findings", "eng", eng, "user", u.Username, "err", err)
	}
	return im, nil
}

// linkRetest links the issues of a file imported into a retest to the copies
// of the findings they became in the engagement the retest was made from.
// Nothing is linked when u does not see that one. A skipped issue, a lead and
// the issue of another finding stay as they are. The caller holds the scan
// lock.
func (s *Store) linkRetest(eng string, res scan.Result, u config.User) error {
	e, err := s.Engagement(eng)
	if err != nil || e.Type != "retest" || !ValidID(e.Source) || !s.CanSee(u, e.Source) {
		return err
	}
	theirs, _, err := s.scanIssues(e.Source)
	if errors.Is(err, ErrNotFound) { // it is deleted
		return nil
	}
	if err != nil {
		return err
	}
	inFile := make(map[string]bool, len(res.Issues))
	for _, is := range res.Issues {
		inFile[is.Key] = true
	}
	from := map[string]string{} // the finding there by the issue's key
	for _, is := range theirs {
		if is.State == "finding" && is.Tool == res.Tool && inFile[is.Key] {
			from[is.Key] = is.Ref
		}
	}
	if len(from) == 0 {
		return nil
	}
	mine, _, err := s.scanIssues(eng)
	if err != nil {
		return err
	}
	copies := map[string]FindingRef{} // by the folder there; one without a folder: there is none
	var links []db.ScanLink
	for _, is := range mine {
		dir := from[is.Key]
		if dir == "" || is.Tool != res.Tool || is.State != "new" && is.State != "finding" {
			continue
		}
		c, ok := copies[dir]
		if !ok {
			if src, err := s.Finding(e.Source, dir); err == nil {
				ref, ok := s.copyIn(e, src.F.Meta.ID)
				if !ok { // the copy of the finding it was merged into
					if src, ok, err = s.mergedInto(src); err != nil {
						return err
					} else if ok {
						ref, ok = s.copyIn(e, src.F.Meta.ID)
					}
				}
				if ok {
					if c, ok, err = s.mergedInto(ref); err != nil {
						return err
					} else if !ok {
						c = ref // withdrawn: the issue is its all the same
					}
				}
			}
			copies[dir] = c
		}
		if c.Dir != "" && (is.State == "new" || is.Ref == c.Dir) {
			links = append(links, db.ScanLink{ID: is.ID, Ref: c.Dir, Has: c.F.Meta.Assets})
		}
	}
	if len(links) == 0 {
		return nil
	}
	return s.db.LinkScans(eng, links)
}

// scanCopy is the finding of retest e in the folder dir when it is the copy of
// one: no issue of the retest made it. A file that cannot be read counts as
// none.
func (s *Store) scanCopy(e Engagement, dir string) (ref FindingRef, ok bool) {
	ref, err := s.Finding(e.ID, dir)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			s.Log().Error("retest copy not read", "eng", e.ID, "finding", LogID(dir), "err", err)
		}
		return FindingRef{}, false
	}
	return ref, ref.Dir == dir && ref.F.Meta.Retest != nil
}

// ScanNotSeen are the assets of the finding of a retest's issue that no import
// into the retest has for any issue of that finding. ok is false for an issue
// that is not linked to the copy of a finding. u reads it (mayRead).
func (s *Store) ScanNotSeen(eng string, is ScanIssue, u config.User) (as []finding.Asset, ok bool, err error) {
	if err := s.mayRead(eng, u); err != nil {
		return nil, false, err
	}
	if is.State != "finding" {
		return nil, false, nil
	}
	e, err := s.Engagement(eng)
	if err != nil || e.Type != "retest" {
		return nil, false, err
	}
	ref, ok := s.scanCopy(e, is.Ref)
	if !ok {
		return nil, false, nil
	}
	seen, err := s.db.ScanAssetsOf(eng, ref.Dir, 0)
	if err != nil {
		return nil, false, err
	}
	has := make(map[string]bool, len(seen))
	for _, a := range seen {
		has[a.Key()] = true
	}
	for _, a := range ref.F.Meta.Assets {
		if !has[a.Key()] {
			as = append(as, a)
		}
	}
	return as, true, nil
}

// ScanImports lists the files imported into eng, newest first, for u (mayRead).
func (s *Store) ScanImports(eng string, u config.User) ([]ScanImport, error) {
	if err := s.mayRead(eng, u); err != nil {
		return nil, err
	}
	return s.db.ScanImports(eng)
}

// ScanIssues lists eng's issues without their texts, for u (mayRead). One whose
// finding is gone is new again.
func (s *Store) ScanIssues(eng string, u config.User) ([]ScanIssue, error) {
	if err := s.mayRead(eng, u); err != nil {
		return nil, err
	}
	l, _, err := s.scanIssues(eng)
	return l, err
}

// scanIssues is ScanIssues with gone, the issues that read new because their
// finding is gone: their rows still have the link.
func (s *Store) scanIssues(eng string) (l []ScanIssue, gone []int64, err error) {
	if l, err = s.db.ScanIssues(eng); err != nil {
		return nil, nil, err
	}
	dirs, err := s.FindingDirs(eng)
	if err != nil {
		return nil, nil, err
	}
	there := make(map[string]bool, len(dirs))
	for _, d := range dirs {
		there[d] = true
	}
	for i := range l {
		is := linkedScan(l[i], there[l[i].Ref])
		if is.State != l[i].State {
			gone = append(gone, is.ID)
		}
		l[i] = is
	}
	return l, gone, nil
}

// linkedScan is is as it reads with its finding there or gone.
func linkedScan(is ScanIssue, there bool) ScanIssue {
	if is.State == "finding" && !there {
		is.State, is.Ref, is.Fresh = "new", "", 0
	}
	return is
}

// ScanIssue is one issue of eng with its texts and its first assets (at most
// limit; 0 = all), for u (mayRead).
func (s *Store) ScanIssue(eng string, id int64, limit int, u config.User) (ScanIssue, []finding.Asset, error) {
	if err := s.mayRead(eng, u); err != nil {
		return ScanIssue{}, nil, err
	}
	return s.scanIssue(eng, id, limit)
}

// scanIssue is ScanIssue for a write, which asks for its own rights.
func (s *Store) scanIssue(eng string, id int64, limit int) (ScanIssue, []finding.Asset, error) {
	if err := s.board(eng); err != nil {
		return ScanIssue{}, nil, err
	}
	is, err := s.db.ScanIssue(eng, id)
	if err != nil {
		return ScanIssue{}, nil, boardErr(err)
	}
	as, err := s.db.ScanAssets(eng, id, limit)
	if err != nil {
		return ScanIssue{}, nil, boardErr(err)
	}
	there := false
	if ValidID(is.Ref) {
		_, err := s.root.Stat(findingPath(eng, is.Ref))
		there = err == nil
	}
	return linkedScan(is, there), as, nil
}

// DraftScanIssues makes a draft finding, by u, of each issue of ids: its
// texts, its severity and every asset, without a CVSS vector. One with a
// template (ScanTemplate) is made from that. An issue that
// cannot be one is skipped with the reason, and the run goes on; an archived
// engagement ends it.
func (s *Store) DraftScanIssues(eng string, ids []int64, u config.User) ([]ScanTaken, error) {
	return s.eachScan(eng, ids, func(id int64) (string, error) { return s.draftScan(eng, id, u) })
}

// eachScan runs do for each of ids, once, under the scan lock; do returns what
// the issue became, or why it is skipped. ErrArchived ends the run.
func (s *Store) eachScan(eng string, ids []int64, do func(id int64) (ref string, err error)) ([]ScanTaken, error) {
	if err := s.board(eng); err != nil {
		return nil, err
	}
	switch {
	case len(ids) == 0:
		return nil, fmt.Errorf("%w: select at least one issue", ErrInvalidValue)
	case len(ids) > MaxScanPick:
		return nil, fmt.Errorf("%w: select at most %d issues", ErrInvalidValue, MaxScanPick)
	}
	defer s.scanLock(eng)()
	if err := s.writable(eng); err != nil {
		return nil, err
	}
	var out []ScanTaken
	for i, id := range ids {
		if slices.Contains(ids[:i], id) {
			continue
		}
		ref, err := do(id)
		if errors.Is(err, ErrArchived) {
			return out, err
		}
		out = append(out, ScanTaken{ID: id, Ref: ref, Err: err})
	}
	return out, nil
}

var errScanUnknown = &workflow.Denied{Reason: "unknown issue"}

// scanTaken is why nothing more can be done with an issue that has a finding
// or a lead (nil: it has none).
func scanTaken(is ScanIssue) error {
	switch is.State {
	case "finding":
		return &workflow.Denied{Reason: LogID(is.Ref) + " already"}
	case "lead":
		return &workflow.Denied{Reason: is.Ref + " already"}
	}
	return nil
}

// SkipScanIssues puts the new ones of eng's issues ids aside, or with skip
// false takes skipped ones back; each other one is left with the reason. A
// skipped issue stays so when its file comes again.
func (s *Store) SkipScanIssues(eng string, ids []int64, skip bool) ([]ScanTaken, error) {
	if err := s.board(eng); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: select at least one issue", ErrInvalidValue)
	}
	defer s.scanLock(eng)()
	if err := s.writable(eng); err != nil {
		return nil, err
	}
	l, gone, err := s.scanIssues(eng)
	if err != nil {
		return nil, err
	}
	issues := make(map[int64]ScanIssue, len(l))
	for _, is := range l {
		issues[is.ID] = is
	}
	var out []ScanTaken
	var move, free []int64
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		is, ok := issues[id]
		var why error
		switch {
		case !ok:
			why = errScanUnknown
		case scanTaken(is) != nil:
			why = scanTaken(is)
		case skip && is.State == "skipped":
			why = &workflow.Denied{Reason: "skipped already"}
		case !skip && is.State != "skipped":
			why = &workflow.Denied{Reason: "not skipped"}
		default:
			move = append(move, id)
			if slices.Contains(gone, id) {
				free = append(free, id)
			}
		}
		out = append(out, ScanTaken{ID: id, Err: why})
	}
	if len(move) == 0 {
		return out, nil
	}
	if _, err := s.db.SkipScanIssues(eng, move, free, skip); err != nil {
		return nil, err
	}
	return out, nil
}

// CanRemoveScan: who imported a file into eng takes it back, and a director.
func (s *Store) CanRemoveScan(u config.User, eng string, im ScanImport) bool {
	return im.By == u.Username || workflow.AtLeast(s.In(u, eng), "director")
}

// RemoveScan takes back import id of eng, as u: the issues and the assets it
// brought that are in no finding. Only the newest can go (ErrScanNotNewest).
// No finding changes.
func (s *Store) RemoveScan(eng string, id int64, u config.User) error {
	if err := s.board(eng); err != nil {
		return err
	}
	defer s.scanLock(eng)()
	if err := s.writable(eng); err != nil {
		return err
	}
	im, err := s.db.ScanImport(eng, id)
	if err != nil {
		return boardErr(err)
	}
	if !s.CanRemoveScan(u, eng, im) {
		return &workflow.Denied{Reason: "only " + im.By + ", a director or a lead can remove this import"}
	}
	l, gone, err := s.scanIssues(eng)
	if err != nil {
		return err
	}
	linked, err := s.linkedCopies(eng, l)
	if err != nil {
		return err
	}
	if err := s.db.DropScan(eng, id, gone, linked...); err != nil {
		return boardErr(err)
	}
	s.scanAudit(u, "eng.scan_remove", im)
	return nil
}

// linkedCopies are those of l, eng's issues, that an import linked and no
// person: their finding is a copy of a retest.
func (s *Store) linkedCopies(eng string, l []ScanIssue) ([]int64, error) {
	e, err := s.Engagement(eng)
	if err != nil || e.Type != "retest" {
		return nil, err
	}
	var out []int64
	copies := map[string]bool{}
	for _, is := range l {
		if is.State != "finding" {
			continue
		}
		if _, known := copies[is.Ref]; !known {
			_, copies[is.Ref] = s.scanCopy(e, is.Ref)
		}
		if copies[is.Ref] {
			out = append(out, is.ID)
		}
	}
	return out, nil
}

// scanKind is the format of import im, without the tool's name a SARIF file
// gives: the logs hold no text of a file.
func scanKind(im ScanImport) string {
	kind, _, _ := strings.Cut(im.Tool, ":")
	return kind
}

// scanAudit writes what u did with import im into the audit log. It is done by
// then: an error would have the person do it again.
func (s *Store) scanAudit(u config.User, action string, im ScanImport) {
	detail := fmt.Sprintf("%s · %d issues · %d assets", scanKind(im), im.Issues, im.Assets)
	if err := s.db.Audit(u.Username, action, im.Eng, detail); err != nil {
		s.Log().Error("scan: the import is not in the audit log", "eng", im.Eng, "user", u.Username, "action", action, "err", err)
	}
}

var errScanAssetText = &workflow.Denied{Reason: "too much text in the assets"}

// scanAssetsFit says whether a finding takes these assets. They are never cut:
// a finding with some of its hosts looks whole.
func scanAssetsFit(as []finding.Asset) error {
	if len(as) > maxScanAssets {
		return &workflow.Denied{Reason: "more than 5,000 assets"}
	}
	n := 0
	for _, a := range as {
		n += len(a.Host) + len(a.URL) + len(a.Port) + len(a.Note)
	}
	if n > maxScanAssetText {
		return errScanAssetText
	}
	return nil
}

// freeScan is an issue that nothing was made of, with its first assets (at most
// limit); is says which one it is also when it is taken. The caller holds the
// scan lock.
func (s *Store) freeScan(eng string, id int64, limit int) (is ScanIssue, as []finding.Asset, err error) {
	is, as, err = s.scanIssue(eng, id, limit)
	switch {
	case errors.Is(err, ErrNotFound):
		err = errScanUnknown
	case err == nil:
		err = scanTaken(is)
	}
	return is, as, err
}

// draftScan makes the finding of one issue and links the issue to it. The
// caller holds the scan lock.
func (s *Store) draftScan(eng string, id int64, u config.User) (string, error) {
	is, as, err := s.freeScan(eng, id, maxScanAssets+1)
	if err == nil {
		err = scanAssetsFit(as)
	}
	if err != nil {
		return "", err
	}
	slug, _, err := s.ScanTemplate(is)
	if err != nil {
		return "", err
	}
	var ref FindingRef
	if slug != "" {
		ref, err = s.scanFromTemplate(eng, slug, is, as, u)
	} else {
		ref, err = s.scanFinding(eng, is, as, u)
	}
	if err != nil {
		return "", err
	}
	s.linkScan(eng, []int64{id}, ref)
	return ref.Dir, nil
}

// MergeScanIssues makes one draft finding, by u, of 2 to MaxScanPick issues of
// eng, or none when one of them cannot be in it. The first by severity, then by
// assets, gives title, severity, solution and evidence; the descriptions stand
// under the issues' titles, and references and assets are in it once.
func (s *Store) MergeScanIssues(eng string, ids []int64, u config.User) (FindingRef, error) {
	if err := s.board(eng); err != nil {
		return FindingRef{}, err
	}
	if len(ids) > MaxScanPick {
		return FindingRef{}, fmt.Errorf("%w: select at most %d issues", ErrInvalidValue, MaxScanPick)
	}
	var pick []int64
	for _, id := range ids {
		if !slices.Contains(pick, id) {
			pick = append(pick, id)
		}
	}
	if len(pick) < 2 {
		return FindingRef{}, fmt.Errorf("%w: tick at least two", ErrInvalidValue)
	}
	defer s.scanLock(eng)()
	if err := s.writable(eng); err != nil {
		return FindingRef{}, err
	}
	parts := make([]scanPart, 0, len(pick))
	for _, id := range pick {
		is, as, err := s.freeScan(eng, id, maxScanAssets+1)
		var d *workflow.Denied
		if errors.As(err, &d) {
			err = &ScanPickError{ID: id, Title: is.Title, Reason: d.Reason}
		}
		if err != nil {
			return FindingRef{}, err
		}
		parts = append(parts, scanPart{is, as})
	}
	is, as := mergeScans(parts)
	if err := scanAssetsFit(as); err != nil {
		return FindingRef{}, err
	}
	tooMuch := fmt.Errorf("%w: too much text: take fewer issues", ErrInvalidValue)
	if len(is.Description)+len(is.Solution)+len(is.Evidence)+len(is.Refs) > maxScanMerge {
		return FindingRef{}, tooMuch
	}
	ref, err := s.scanFinding(eng, is, as, u)
	if err == errScanAssetText { // the assets alone fit
		err = tooMuch
	}
	if err != nil {
		return FindingRef{}, err
	}
	s.linkScan(eng, pick, ref)
	return ref, nil
}

// LeadScanIssues puts each issue of ids on the team board, by u: an open lead
// with the first asset as its host, the description as its first message and
// solution, evidence and the number of assets as its second. An issue that
// cannot be one is skipped with the reason. The texts are a scanner's, so an
// @name in them notifies nobody.
func (s *Store) LeadScanIssues(eng string, ids []int64, u config.User) ([]ScanTaken, error) {
	made := false
	defer func() {
		if made { // once for all of them
			s.notify(Change{Eng: eng, Kind: ChangeBoard})
		}
	}()
	return s.eachScan(eng, ids, func(id int64) (string, error) {
		is, as, err := s.freeScan(eng, id, 1)
		if err != nil {
			return "", err
		}
		n := Note{Eng: eng, Title: scan.Line(CleanTitle(is.Title), MaxNoteTitle), Author: u.Username, State: "open"}
		if len(as) > 0 {
			n.Host = cmp.Or(as[0].Host, as[0].URL)
		}
		if slices.Contains(s.Config().Severities, is.Severity) {
			n.Severity = is.Severity
		}
		more := countAssets(is.Assets, "asset")
		for _, p := range [][2]string{{"Solution", is.Solution}, {"Evidence", is.Evidence}} {
			if p[1] != "" {
				more += "\n\n### " + p[0] + "\n\n" + p[1]
			}
		}
		texts := []string{cmp.Or(is.Description, scan.Text(n.Title)), more}
		for i, t := range texts {
			texts[i] = scan.Cut(t, chat.MaxText)
		}
		num, err := s.db.LeadScanIssue(id, n, texts, NoteID)
		if err != nil {
			return "", boardErr(err)
		}
		made = true
		return NoteID(num), nil
	})
}

// AddScanAssets gives the finding or the lead of each issue of ids the assets
// that came since it was made, as u: a finding those it lacks, in one commit,
// for who may edit it; a lead a message that names them. A finding that was
// merged into another gives them to that one. An issue with nothing new, or whose
// finding is withdrawn or cannot take them, is left with the reason.
func (s *Store) AddScanAssets(eng string, ids []int64, u config.User) ([]ScanTaken, error) {
	told := false
	defer func() {
		if told { // once for all of them
			s.notify(Change{Eng: eng, Kind: ChangeBoard})
		}
	}()
	return s.eachScan(eng, ids, func(id int64) (string, error) {
		is, _, err := s.scanIssue(eng, id, 1)
		switch {
		case errors.Is(err, ErrNotFound):
			return "", errScanUnknown
		case err != nil:
			return "", err
		case is.Fresh == 0 || is.State != "finding" && is.State != "lead":
			return "", &workflow.Denied{Reason: "nothing new"}
		}
		as, err := s.db.NewScanAssets(eng, id, maxScanAssets+1)
		if err != nil {
			return "", err
		}
		if is.State == "lead" {
			err = s.tellScanLead(eng, is, as, u)
			told = told || err == nil
			return is.Ref, err
		}
		ref, err := s.Finding(eng, is.Ref)
		if err != nil {
			return "", err
		}
		if ref.Dir != is.Ref { // the number alone was found: another finding's
			return "", ErrNotFound
		}
		to, ok, err := s.mergedInto(ref)
		switch {
		case err != nil:
			return "", err
		case !ok:
			return "", &workflow.Denied{Reason: ref.F.Meta.ID + " is withdrawn"}
		}
		if err := s.editPart(eng, to.Dir, scanAssets(as), u); err != nil {
			return "", err
		}
		s.linkScan(eng, []int64{id}, to)
		return to.Dir, nil
	})
}

// scanAssets is the Part that adds the assets a finding lacks to its list as it
// is under the lock, so it needs no base.
type scanAssets []finding.Asset

func (e scanAssets) check(*Store) error {
	_, err := CleanAssets(e)
	return err
}

func (e scanAssets) apply(_ *Store, f *finding.Finding) (string, error) {
	if f.Meta.Status == workflow.Withdrawn { // since AddScanAssets looked
		return "", &workflow.Denied{Reason: f.Meta.ID + " is withdrawn"}
	}
	list := slices.Clone(f.Meta.Assets)
	has := make(map[string]bool, len(list))
	for _, a := range list {
		has[a.Key()] = true
	}
	add, err := CleanAssets(e)
	if err != nil {
		return "", err
	}
	for _, a := range add {
		if !has[a.Key()] {
			has[a.Key()] = true
			list = append(list, a)
		}
	}
	const msg = "edit assets"
	if len(list) == len(f.Meta.Assets) {
		return msg, nil
	}
	if err := scanAssetsFit(list); err != nil {
		return "", err
	}
	if err := f.SetMeta("assets", list); err != nil {
		return "", err
	}
	if len(f.Bytes()) > maxScanDraft {
		return "", errScanAssetText
	}
	return msg, nil
}

func (e scanAssets) unchecked() Part { return e }

// tellScanLead posts the new assets as to the lead of an issue. They are a
// scanner's text: an @name in them notifies nobody.
func (s *Store) tellScanLead(eng string, is ScanIssue, as []finding.Asset, u config.User) error {
	num, ok := ParseNoteID(is.Ref)
	if !ok {
		return ErrNotFound
	}
	var b strings.Builder
	b.WriteString(countAssets(is.Fresh, "new asset") + "\n")
	for _, a := range as {
		at := cmp.Or(a.Host, a.URL)
		if a.Host != "" && a.Port != "" {
			at = net.JoinHostPort(a.Host, a.Port)
		}
		b.WriteString("\n- " + scan.Text(at))
	}
	err := s.db.TellScanLead(eng, is.ID, num, is.Ref, u.Username, scan.Cut(b.String(), chat.MaxText))
	if errors.Is(err, db.ErrBoardLocked) {
		return &workflow.Denied{Reason: is.Ref + " is a finding now"}
	}
	return boardErr(err)
}

// countAssets is "1 asset" or "1,932 assets".
func countAssets(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return scan.Thousands(n) + " " + what
}

// leadAssets are the assets of the finding made of lead n: those of its scan
// issue, after the lead's own host when an edit gave it another one.
func (s *Store) leadAssets(n Note) ([]finding.Asset, error) {
	as, err := s.db.ScanAssetsOf(n.Eng, NoteID(n.Num), maxScanAssets+1)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(as, func(a finding.Asset) bool { return strings.EqualFold(cmp.Or(a.Host, a.URL), n.Host) }) {
		as = append(noteAsset(n.Host), as...)
	}
	return as, scanAssetsFit(as)
}

// moveScan links the scan issue of a lead to the finding made of the lead. The
// finding is there: without it the issue still is the lead's, which links to it.
func (s *Store) moveScan(eng, lead string, ref FindingRef) {
	err := s.db.MoveScanRef(eng, lead, ref.Dir)
	if err == nil {
		return
	}
	s.Log().Warn("scan: the link of a lead's issue to its finding is tried again", "eng", eng, "note", lead, "finding", LogID(ref.Dir), "err", err)
	if err = s.db.MoveScanRef(eng, lead, ref.Dir); err != nil {
		s.Log().Error("scan: a lead's issue is not linked to its finding", "eng", eng, "note", lead, "finding", LogID(ref.Dir), "err", err)
	}
}

// scanPart is one issue of several that become one finding.
type scanPart struct {
	is ScanIssue
	as []finding.Asset
}

// mergeScans is the one issue that parts, at least one, are together.
func mergeScans(parts []scanPart) (ScanIssue, []finding.Asset) {
	slices.SortFunc(parts, func(a, b scanPart) int {
		return cmp.Or(cmp.Compare(slices.Index(config.RatingSeverities, a.is.Severity), slices.Index(config.RatingSeverities, b.is.Severity)),
			cmp.Compare(b.is.Assets, a.is.Assets), strings.Compare(a.is.Title, b.is.Title), cmp.Compare(a.is.ID, b.is.ID))
	})
	out := parts[0].is
	var texts, refs []string
	var as []finding.Asset
	at := map[string]int{}
	for _, p := range parts {
		title := scan.Text(scan.Line(p.is.Title, 200))
		if strings.HasSuffix(title, "#") && !strings.HasSuffix(title, `\#`) { // it would end the heading
			title = title[:len(title)-1] + `\#`
		}
		texts = append(texts, strings.TrimSpace("### "+title+"\n\n"+p.is.Description))
		for r := range strings.SplitSeq(p.is.Refs, "\n") {
			if r != "" && !slices.Contains(refs, r) {
				refs = append(refs, r)
			}
		}
		for _, a := range p.as {
			i, ok := at[a.Key()]
			if !ok {
				at[a.Key()] = len(as)
				as = append(as, a)
				continue
			}
			had := as[i].Note
			switch note := had + "; " + a.Note; {
			case a.Note == "" || slices.Contains(strings.Split(had, "; "), a.Note):
			case had == "":
				as[i].Note = a.Note
			case len(note) <= 2000: // as much as a finding takes
				as[i].Note = note
			}
		}
	}
	out.Description, out.Refs = strings.Join(texts, "\n\n"), strings.Join(refs, "\n")
	return out, as
}

// scanFinding makes the draft finding of an issue with the assets as.
func (s *Store) scanFinding(eng string, is ScanIssue, as []finding.Asset, u config.User) (FindingRef, error) {
	as, err := CleanAssets(as)
	if err != nil {
		return FindingRef{}, err
	}
	a := AuthorOf(u)
	title := scan.Line(CleanTitle(is.Title), 200)
	sections := s.Config().Sections
	return s.createFinding(eng, title, a, func(id string) (*finding.Finding, error) {
		f := finding.New(id, title, a.Name, sections)
		for name, body := range scanSections(sections, is) {
			f.SetSection(name, body)
		}
		if len(as) > 0 {
			if err := f.SetMeta("assets", as); err != nil {
				return nil, err
			}
		}
		if err := f.SetMeta("severity", is.Severity); err != nil {
			return nil, err
		}
		if len(f.Bytes()) > maxScanDraft {
			return nil, errScanAssetText
		}
		return f, nil
	})
}

// linkScan links the issues ids to the finding made of them. It is there:
// without the link an issue reads new, and nothing else is wrong.
func (s *Store) linkScan(eng string, ids []int64, ref FindingRef) {
	err := s.db.TakeScanIssues(eng, ids, "finding", ref.Dir)
	if err == nil {
		return
	}
	s.Log().Warn("scan: an issue's link to its finding is tried again", "eng", eng, "finding", LogID(ref.Dir), "err", err)
	if err = s.db.TakeScanIssues(eng, ids, "finding", ref.Dir); err != nil {
		s.Log().Error("scan: an issue is not linked to its finding", "eng", eng, "finding", LogID(ref.Dir), "err", err)
	}
}

// scanSections are the texts of is by the configured section each goes to:
// the first there is of its names, without case. One with no such section goes
// to the end of the first section, under a heading.
func scanSections(sections []string, is ScanIssue) map[string]string {
	out := map[string]string{}
	if len(sections) == 0 {
		return out
	}
	add := func(sec, text string) {
		if out[sec] != "" {
			text = out[sec] + "\n\n" + text
		}
		out[sec] = text
	}
	named := func(names []string) string {
		for _, n := range names {
			if i := slices.IndexFunc(sections, func(sec string) bool { return strings.EqualFold(sec, n) }); i >= 0 {
				return sections[i]
			}
		}
		return ""
	}
	type part struct {
		text, heading string
		names         []string
	}
	var rest []part
	for _, p := range []part{
		{is.Description, "Description", []string{"Description"}},
		{is.Solution, "Remediation", []string{"Remediation", "Recommendation", "Recommendations", "Solution"}},
		{is.Evidence, "Evidence", []string{"Steps to Reproduce", "Proof of Concept", "Evidence"}},
		{is.Refs, "References", []string{"References"}},
	} {
		if p.text == "" {
			continue
		}
		if sec := named(p.names); sec != "" {
			add(sec, p.text)
		} else {
			rest = append(rest, p)
		}
	}
	for _, p := range rest { // after what the first section has of its own
		add(sections[0], "### "+p.heading+"\n\n"+p.text)
	}
	return out
}
