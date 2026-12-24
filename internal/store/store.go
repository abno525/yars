// Package store maps the data repo layout to engagements and findings.
// Content (finding.md, attachments) lives in git: every content write is a
// single commit. Workflow state and chat live in the YARS database. All file
// access goes through an os.Root so symlinks cannot reach outside the
// repository.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/lru"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

var (
	ErrNotFound    = errors.New("not found")
	ErrConflict    = errors.New("the finding changed since you read it")
	ErrInvalidBody = errors.New("invalid section body")
	// ErrInvalidValue marks a rejected front-matter value (CVSS vector, severity).
	ErrInvalidValue = errors.New("invalid value")
	// ErrNoDB: workflow and chat need the YARS database, which only the server
	// has (a local clone holds content only).
	ErrNoDB = errors.New("workflow state and chat are kept on the YARS server; use its web UI or its /mcp endpoint")
	// ErrUnreadable marks a finding file that does not parse (an
	// *UnreadableError says which and why).
	ErrUnreadable = errors.New("cannot be read")
)

// UnreadableError is a finding file that does not parse.
type UnreadableError struct {
	Eng, Dir string
	Err      error
}

func (e *UnreadableError) Error() string {
	return e.Eng + "/" + e.Dir + ": " + ErrUnreadable.Error() + ": " + e.Err.Error()
}

func (e *UnreadableError) Unwrap() []error { return []error{ErrUnreadable, e.Err} }

// SectionError is an ErrInvalidBody that names the section, whose name can
// be a pushed file's heading.
type SectionError struct {
	Name string
	Err  error
}

func (e *SectionError) Error() string {
	return ErrInvalidBody.Error() + ": " + e.Name + ": " + e.Err.Error()
}

func (e *SectionError) Unwrap() []error { return []error{ErrInvalidBody, e.Err} }

type Engagement struct {
	ID     string `yaml:"-" json:"id"`
	Name   string `yaml:"name" json:"name"`
	Client string `yaml:"client" json:"client"`
	Type   string `yaml:"type" json:"type"`
	Source string `yaml:"source,omitempty" json:"source"`
	Start  string `yaml:"start,omitempty" json:"start"`
	End    string `yaml:"end,omitempty" json:"end"`
	// AI is "off" when the client allows no AI on its findings: no AI rule
	// and no Fix with AI runs there. Absent or "on" is on (AIOff reads it).
	AI string `yaml:"ai,omitempty" json:"ai,omitempty"`
	// Brand is the brand its reports print (.yars/brands/<id>.yaml); "" is
	// the brand "default", or YARS's own without one.
	Brand string `yaml:"brand,omitempty" json:"brand,omitempty"`
	// Risk is the overall risk its report prints: the name of a configured
	// severity, set by a person; "" is none.
	Risk RiskName `yaml:"risk,omitempty" json:"risk,omitempty"`
	// Testers is the line of names on its report's cover, set by a person; ""
	// is the one Store.Testers works out. TypedTesters reads it.
	Testers NameLine `yaml:"testers,omitempty" json:"testers,omitempty"`
	// Archived is read from the database: the engagement is read only.
	Archived bool `yaml:"-" json:"archived"`
}

// AIOff reports whether the engagement takes no AI: every value of ai but
// none and "on" (a value the checks refuse reads as off where it is on disk
// all the same).
func (e Engagement) AIOff() bool { return e.AI != "" && e.AI != "on" }

type FindingRef struct {
	EngID, Dir string
	F          *finding.Finding
	// Hash is the ContentHash of finding.md as read ("" for a ref not read
	// from disk); Modified is when the file last changed on disk (zero when
	// unknown). Full is its ApprovalHash, read with it: what an approval or
	// a sign-off given for this content is bound to.
	Hash     string
	Full     string
	Modified time.Time
	// LocalNumber: the finding was just made in a clone under a number the
	// server did not give, which somebody else may take too
	LocalNumber bool
}

type Store struct {
	repo    *gitrepo.Repo
	db      *db.DB // nil on a local clone: content only
	root    *os.Root
	rootErr error

	cfgMu   sync.RWMutex
	cfg     config.Config // read through Config()
	cfgSubs []func(config.Config)
	// workflowKey is config.yaml's workflow key as New was given it: fixed
	// by yars init, so applyConfig keeps it whatever a later config says
	workflowKey string
	// applyMu orders configurations: each is set and handed to every
	// subscriber before the next (taken before mainMu, never under it)
	applyMu sync.Mutex

	// Git work is serialized per repository: one lock per engagement repo
	// (created on first use) and one for the main repo. Lock order: an
	// engagement's lock before mainMu. Database-only writes (chat,
	// transitions, reviewers) take neither; SQLite serializes them.
	locksMu  sync.Mutex
	engLocks map[string]*repoLock
	mainMu   repoLock
	// lockWarn is the wait for a repository's lock that is logged as a
	// warning (0 = defaultLockWarn)
	lockWarn time.Duration

	merging sync.Map // "<eng>/<dir>" of a finding being merged away

	// scanLocks (*sync.Mutex by engagement) are held while the scan rows of
	// an engagement change: an import's write, a pick. Lock order: before the
	// engagement's repository lock, never under it. scanning counts the files
	// being read (maxScans)
	scanLocks sync.Map
	scanning  atomic.Int32

	// heads caches each repo's HEAD ("" key = main repo), read from the
	// files under .git (no git process). Our own commits and pushes
	// (Invalidate) drop entries; headGen guards against storing a value
	// read before an invalidation.
	headsMu sync.RWMutex
	heads   map[string]string
	headGen uint64

	reposMu sync.Mutex
	repos   map[string]*gitrepo.Repo // opened engagement repos
	// deleting counts the deletions in progress by engagement (under reposMu)
	deleting map[string]int

	// links caches the main repo's gitlinks (under mainMu), valid while the
	// main HEAD is linksAt.
	links   map[string]string
	linksAt string

	// views is what each account's view of the main repo was made from, by
	// folder (under mainMu): with the same again there is nothing to do.
	// viewsSetUp are the folders this process has set up (setUpView).
	views      map[string]string
	viewsSetUp sync.Map

	// tplHist caches the templates' versions, valid while the main HEAD is
	// tplHistAt.
	tplHistMu sync.Mutex
	tplHist   map[string][]TemplateVersion
	tplHistAt string
	// tplBlobs keeps the files TemplateAt read, by slug and commit
	tplBlobs *lru.Cache[string, []byte]

	subsMu sync.RWMutex
	subs   []func(Change)
	evSubs []func(Event) // domain events (see OnEvent)

	// Linter, when set, runs the style rules; error-level violations block
	// submit and approve (unless dismissed).
	Linter Linter

	// NumberFrom, when set (yars mcp on a clone), asks the server for a
	// finding number of eng. An error: the next free one of the clone is
	// taken. A store with a database never asks. Set it before the first
	// request.
	NumberFrom func(eng string) (int, error)

	// Logger takes the store's log lines; nil writes none. yars serve sets
	// it before the first request.
	Logger *slog.Logger

	// checksMu makes starting a check one at a time (held across its
	// database writes, so never taken inside a transaction)
	checksMu sync.Mutex
	// check runs in progress, by "<eng>/<fid>"; runningMu is held only to
	// read or change the map, never across a database call
	runningMu sync.Mutex
	running   map[string]int64
	// stops is how each of those runs is cancelled (CancelRun), by the same
	// key, under runningMu
	stops   map[string]*runStop
	checkWG sync.WaitGroup
	// check runs holding a slot (checks.max_running) and the ones waiting
	// for one, oldest first; queueMu is held only to read or change them.
	// activeBy counts the slots each account's runs hold, and served is the
	// turn (serveSeq) each account last got a slot at: the next free slot
	// goes to the account that holds the fewest, then to the one that waited
	// longest (pumpChecks)
	queueMu       sync.Mutex
	active        int
	activeBy      map[string]int
	served        map[string]uint64
	serveSeq      uint64
	queue         []checkJob
	checksStopped bool // StopChecks: nothing more starts
	// every Fix with AI runs under fixCtx; StopFixes cancels it
	fixOnce sync.Once
	fixCtx  context.Context
	fixStop context.CancelFunc

	beforeWrite func() // test hook: runs between reading and writing
	// deleteHook (test hook) runs in a deletion before the steps "record",
	// "main", "files" and "finished"; an error stops it there (stopAt)
	deleteHook func(step string) error
	// afterCommit (test hook) runs once a finding's commit is made, before
	// the database write that follows it: a test stops the store there
	afterCommit func()
	// moveStep (test hook) runs in a move after the steps "row", "evidence",
	// "files", "target", "talk", "source" and "done" (MoveFinding)
	moveStep func(step string)
	// atStart is what the start's pass found (Recover); nil before it ran
	atStart atomic.Pointer[Integrity]
	// beforePurgeGC (test hook) runs in a purge after the rewrite, before
	// the old objects are removed; an error fails the purge there
	beforePurgeGC func() error
	beforeGateMap func() // test hook: the check gate and CheckStatus, between reading the latest run and the running map
	beforeJoin    func() // test hook: a check start that found a run under way, before it reads that run
	beforeFinish  func() // test hook: a check run, between its rules and storing their results
	beforeClaim   func() // test hook: Make finding, between reading the note and claiming it
}

type Linter interface {
	Lint(ctx context.Context, f *finding.Finding, kinds rules.Kind) []rules.Violation
}

// New opens the store on repo r. d holds workflow state and chat; nil means
// content only (state reads as draft, state and chat writes return ErrNoDB).
// cfg's workflow is the store's for good (see applyConfig).
func New(r *gitrepo.Repo, cfg config.Config, d *db.DB) *Store {
	root, err := os.OpenRoot(r.Dir)
	s := &Store{repo: r, db: d, cfg: cfg, workflowKey: cfg.Workflow, root: root, rootErr: err,
		tplBlobs: lru.New[string, []byte](tplBlobsKept)}
	s.mainMu.owner = s
	return s
}

// Log is the store's logger (Logger, or one that writes nothing): the
// index, which is built on the store, logs through it too.
func (s *Store) Log() *slog.Logger { return logs.Or(s.Logger) }

// DB is the database (nil on a local clone).
func (s *Store) DB() *db.DB { return s.db }

// Config is the current configuration (Admin › Structure can replace it).
func (s *Store) Config() config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

// Flow is the data folder's workflow (config.yaml's workflow key as the
// store was created with it: applyConfig keeps it).
func (s *Store) Flow() workflow.Flow { return workflow.FlowOf(s.Config()) }

// SetConfig replaces the configuration (after config.yaml was saved, on
// the website or by a push) and tells the OnConfig subscribers.
func (s *Store) SetConfig(c config.Config) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.applyConfig(c)
}

// applyConfig sets c and tells the subscribers, under applyMu, and returns
// c as applied. The workflow stays the one the store was created with (it
// is set by yars init): one c switches is logged and replaced.
func (s *Store) applyConfig(c config.Config) config.Config {
	if pinned := (config.Config{Workflow: s.workflowKey}); c.Simple() != pinned.Simple() {
		s.Log().Warn("config: the workflow is not applied: this data folder keeps the one yars init set",
			"workflow", workflow.FlowOf(pinned).Name())
		c.Workflow = s.workflowKey
	}
	s.cfgMu.Lock()
	s.cfg = c
	subs := s.cfgSubs
	s.cfgMu.Unlock()
	for _, fn := range subs {
		fn(c)
	}
	s.pumpChecks() // a raised checks.max_running starts queued runs
	return c
}

// ReloadConfig applies config.yaml as the main repo has it now and returns
// it as applied (its workflow the store's): read and applied in one step,
// so of two saves (a push, Admin › Structure) the one applied last is the
// one on disk last.
func (s *Store) ReloadConfig() (config.Config, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mainMu.Lock()
	c, err := config.Load(s.repo.Dir)
	s.mainMu.Unlock()
	if err != nil {
		return config.Config{}, err
	}
	return s.applyConfig(c), nil
}

// OnConfig registers fn to be told each configuration SetConfig applies
// (the pages and the check rules keep their own copy).
func (s *Store) OnConfig(fn func(config.Config)) {
	s.cfgMu.Lock()
	s.cfgSubs = append(s.cfgSubs, fn)
	s.cfgMu.Unlock()
}

// reloadConfig applies config.yaml as the main repo has it now (after a
// push). One that does not load keeps the running configuration: the push
// checks refuse those, so it is only logged.
func (s *Store) reloadConfig() {
	if _, err := s.ReloadConfig(); err != nil {
		s.Log().Error("push to the main repo: config.yaml not applied", "err", err)
	}
}
func (s *Store) Repo() *gitrepo.Repo { return s.repo }

// ValidID accepts path-safe names; leading dots (".", "..", ".git") are rejected.
func ValidID(id string) bool { return finding.ValidName(id) }

// BodyHash identifies a section body version for optimistic concurrency.
func BodyHash(body string) string {
	h := sha256.Sum256([]byte(body))
	return hex.EncodeToString(h[:8])
}

func engDir(id string) string { return path.Join("engagements", id) }
func findingPath(eng, dir string) string {
	return path.Join("engagements", eng, "findings", dir, "finding.md")
}

func (s *Store) readDir(p string) ([]fs.DirEntry, error) {
	if s.rootErr != nil {
		return nil, s.rootErr
	}
	return fs.ReadDir(s.root.FS(), p)
}

func (s *Store) readFile(p string) ([]byte, error) {
	if s.rootErr != nil {
		return nil, s.rootErr
	}
	return s.root.ReadFile(p)
}

// writeFile replaces p in one step (a temporary file renamed over it):
// readers that take no lock (chat, workflow changes, pages) never see a
// half-written file. The file is the service user's alone (0600; git keeps
// only the exec bit, so this is no change to it).
func (s *Store) writeFile(p string, b []byte) error { return s.replaceFile(p, b, false) }

// writeSynced is writeFile for a file that nothing else holds (git has no
// copy of it): its bytes are on the disk before it gets its name, so a power
// loss leaves no empty one.
func (s *Store) writeSynced(p string, b []byte) error { return s.replaceFile(p, b, true) }

// tmpSuffix ends the name of a file that is being written.
const tmpSuffix = ".yars-tmp"

func (s *Store) replaceFile(p string, b []byte, synced bool) error {
	if s.rootErr != nil {
		return s.rootErr
	}
	tmp := path.Join(path.Dir(p), "."+path.Base(p)+tmpSuffix)
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil && synced {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = s.root.Rename(tmp, p)
	}
	if err != nil {
		s.root.Remove(tmp)
	}
	return err
}

// AuthorOf maps an account to its git identity.
func AuthorOf(u config.User) gitrepo.Author { return u.GitAuthor() }

// Actor performs a content edit. A config.User is permission-checked against
// the freshly loaded finding (workflow.CanEdit) inside the store lock; a bare
// gitrepo.Author is a trusted internal caller (tools, tests) and is not.
type Actor interface{ GitAuthor() gitrepo.Author }
