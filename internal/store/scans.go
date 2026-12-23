package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/scan"
	"github.com/abno525/yars/internal/workflow"
)

// Scanners' files: their issues are kept in the database, per engagement, and
// become findings one by one, each with every asset. An issue is linked to the
// folder of its finding, never to the number: that of a draft deleted over git
// goes to the next finding, which is another issue's. A link to a folder that
// is gone counts as none, so a stop between a finding's commit and its link
// needs no repair.

// MaxScanPick is how many issues one press takes: each is a commit.
const MaxScanPick = 50

// A draft takes at most maxScanAssets assets with maxScanAssetText bytes of
// host, URL, port and note, and its file is at most maxScanDraft bytes: the
// clones' pre-commit check takes no larger one (gitserve.LintMaxBody).
const (
	maxScanAssets    = 5000
	maxScanAssetText = 512 << 10
	maxScanDraft     = 1 << 20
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
	Ref string // the finding's folder
	Err error  // why it was skipped
}

// scanLock takes the lock of eng's scan rows: an import's write, its removal
// and a pick each hold it, so no issue is taken twice and none gets or loses
// assets while it is.
func (s *Store) scanLock(eng string) (unlock func()) {
	l, _ := s.scanLocks.LoadOrStore(eng, &sync.Mutex{})
	mu := l.(*sync.Mutex)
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
// eng's issues; no finding changes. still (nil: not asked) says whether u may
// still do it once the file is read, which can take long: its error ends the
// import. A file that is refused is a *scan.Error, and nothing of it is kept.
func (s *Store) ImportScan(ctx context.Context, eng, file string, r io.Reader, u config.User, still func() error) (ScanImport, error) {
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
	s.Log().Info("scan imported", "eng", eng, "user", u.Username, "tool", im.Tool, "issues", im.Issues, "assets", im.Assets, "bytes", in.n, "ms", ms)
	s.scanAudit(u, "eng.scan_import", im)
	return im, nil
}

func (s *Store) importScan(ctx context.Context, eng, file string, in *countReader, u config.User, still func() error) (ScanImport, error) {
	defer s.scanning.Add(-1)
	if s.scanning.Add(1) > maxScans {
		return ScanImport{}, ErrScanBusy
	}
	res, err := scan.Read(ctx, in)
	if err != nil {
		return ScanImport{}, err
	}
	if still != nil {
		if err := still(); err != nil {
			return ScanImport{}, err
		}
	}
	defer s.scanLock(eng)()
	im, err := s.db.AddScan(eng, u.Username, scanFileName(file), in.n, res)
	return im, boardErr(err)
}

// ScanImports lists the files imported into eng, newest first.
func (s *Store) ScanImports(eng string) ([]ScanImport, error) {
	if err := s.board(eng); err != nil {
		return nil, err
	}
	return s.db.ScanImports(eng)
}

// ScanIssues lists eng's issues without their texts. One whose finding is
// gone is new again.
func (s *Store) ScanIssues(eng string) ([]ScanIssue, error) {
	if err := s.board(eng); err != nil {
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
// limit; 0 = all).
func (s *Store) ScanIssue(eng string, id int64, limit int) (ScanIssue, []finding.Asset, error) {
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
// texts, its severity and every asset, without a CVSS vector. An issue that
// cannot be one is skipped with the reason, and the run goes on; an archived
// engagement ends it.
func (s *Store) DraftScanIssues(eng string, ids []int64, u config.User) ([]ScanTaken, error) {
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
		ref, err := s.draftScan(eng, id, u)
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

// CanRemoveScan: who imported a file takes it back, and a director.
func CanRemoveScan(u config.User, im ScanImport) bool {
	return im.By == u.Username || workflow.AtLeast(u, "director")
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
	if !CanRemoveScan(u, im) {
		return &workflow.Denied{Reason: "only " + im.By + " or a director can remove this import"}
	}
	_, gone, err := s.scanIssues(eng)
	if err != nil {
		return err
	}
	if err := s.db.DropScan(eng, id, gone); err != nil {
		return boardErr(err)
	}
	s.scanAudit(u, "eng.scan_remove", im)
	return nil
}

// scanAudit writes what u did with import im into the audit log. It is done by
// then: an error would have the person do it again.
func (s *Store) scanAudit(u config.User, action string, im ScanImport) {
	detail := fmt.Sprintf("%s · %d issues · %d assets", im.Tool, im.Issues, im.Assets)
	if err := s.db.Audit(u.Username, action, im.Eng, detail); err != nil {
		s.Log().Error("scan: the import is not in the audit log", "eng", im.Eng, "user", u.Username, "action", action, "err", err)
	}
}

// draftScan makes the finding of one issue and links the issue to it. The
// caller holds the scan lock.
func (s *Store) draftScan(eng string, id int64, u config.User) (string, error) {
	is, as, err := s.ScanIssue(eng, id, maxScanAssets+1)
	switch {
	case errors.Is(err, ErrNotFound):
		return "", errScanUnknown
	case err != nil:
		return "", err
	case scanTaken(is) != nil:
		return "", scanTaken(is)
	case len(as) > maxScanAssets: // never cut: a draft with some of its hosts looks whole
		return "", &workflow.Denied{Reason: "more than 5,000 assets"}
	}
	tooMuch := &workflow.Denied{Reason: "too much text in the assets"}
	n := 0
	for _, a := range as {
		n += len(a.Host) + len(a.URL) + len(a.Port) + len(a.Note)
	}
	if n > maxScanAssetText {
		return "", tooMuch
	}
	if as, err = CleanAssets(as); err != nil {
		return "", err
	}
	a := AuthorOf(u)
	title := scan.Line(CleanTitle(is.Title), 200)
	sections := s.Config().Sections
	ref, err := s.createFinding(eng, title, a, func(id string) (*finding.Finding, error) {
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
			return nil, tooMuch
		}
		return f, nil
	})
	if err != nil {
		return "", err
	}
	// the finding is there: without the link the issue reads new, and nothing
	// else is wrong
	if err = s.db.TakeScanIssue(eng, id, "finding", ref.Dir); err != nil {
		s.Log().Warn("scan: an issue's link to its finding is tried again", "eng", eng, "finding", LogID(ref.Dir), "err", err)
		if err = s.db.TakeScanIssue(eng, id, "finding", ref.Dir); err != nil {
			s.Log().Error("scan: an issue is not linked to its finding", "eng", eng, "finding", LogID(ref.Dir), "err", err)
		}
	}
	return ref.Dir, nil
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
