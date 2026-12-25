// Package web serves the YARS UI: html/template pages with htmx partials.
package web

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/events"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/notify"
	"github.com/abno525/yars/internal/render"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/secret"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/webhook"
	"github.com/abno525/yars/internal/workflow"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

type Server struct {
	Store  *store.Store
	Index  *index.Index
	Auth   *auth.Auth
	Cfg    config.Config
	Rules  *rules.Engine  // optional style rules
	Git    http.Handler   // optional git smart HTTP endpoint, mounted at /git/
	Export *export.Runner // optional exporters
	MCP    http.Handler   // optional MCP endpoint, mounted at /mcp
	// HTTPS: the site is served over HTTPS (TLS here or at a proxy), so
	// responses carry Strict-Transport-Security.
	HTTPS bool
	// SetupCode is the code /setup asks for before it makes the first
	// account (NewSetupCode; yars serve prints it while no account exists).
	// "" makes no first account at all: an empty code is never accepted.
	SetupCode string
	// Events carries live changes to open pages (GET /events); created by
	// Handler when nil. Whoever else changes data (the git server after a
	// push) publishes to the same hub.
	Events *events.Hub
	// Tokens manages API tokens (settings, admin); made from the database
	// when nil.
	Tokens *auth.Tokens
	// Secret encrypts personal keys and the AI key; opened from the data
	// directory's key file on first use when nil.
	Secret *secret.Box
	// Version is the running build's version (Admin › System); "" shows —.
	Version string
	// Source is the address of this build's source code (Settings › About);
	// "" shows no link.
	Source string
	// MigrateStatus lists what in the data directory still needs `yars
	// migrate` (the admin's Migrate status button); nil = nothing known.
	MigrateStatus func() []string
	// Webhooks queues and sends events to outside services; Notifier makes
	// the in-app notifications and email. Both are made from the database
	// when nil and subscribed to the store's events.
	Webhooks *webhook.Service
	Notifier *notify.Notifier
	// Logger takes the server's log lines; nil writes none. The webhook
	// service and the notifier Handler makes log through it too.
	Logger *slog.Logger
	// LogRing holds the service log's last warn and error lines (the logger's
	// own ring, made with it by yars serve), which Admin › System and yars
	// status show; nil shows none.
	LogRing *logs.Ring
	// LogLevel is the service log's level (the logger reads it on every
	// line): Admin › System sets it to debug for 15 minutes and back to what
	// it was. nil leaves that switch disabled.
	LogLevel *slog.LevelVar

	// the debug switch: one period at a time. debugUntil is when it ends
	// (zero: off), debugBase the level to go back to, debugGen tells a late
	// timer that its period is over, debugFor is the period (0 =
	// defaultDebugFor)
	debugMu    sync.Mutex
	debugTimer *time.Timer
	debugUntil time.Time
	debugBase  slog.Level
	debugGen   int
	debugFor   time.Duration

	stop      chan struct{} // closes the background workers (StopWorkers)
	stopOnce  sync.Once
	mailOnce  sync.Once // the notifier is closed (Close)
	hooksOnce sync.Once // the webhook worker is started
	pruneOnce sync.Once // the retention worker is started
	// pruneDone closes when the retention worker has ended (nil: never
	// started). A channel of its own, not a WaitGroup here: the worker's last
	// act must not hold the server
	pruneDone chan struct{}
	track     tracker    // the worker that reads the sent issues' statuses
	dailyMu   sync.Mutex // one daily run at a time (the worker's, a test's)
	restoreMu sync.Mutex // one restore of an uploaded backup at a time
	pages     map[string]*template.Template
	cfgMu     sync.RWMutex // guards Cfg once Admin › Structure saves it
	history   *history.Cache
	started   time.Time
	secretMu  sync.Mutex
	aiTest    atomic.Pointer[aiTestResult] // the last Test on the AI page
	hasUsers  atomic.Bool                  // an account exists (first run is over)
	exports   exportCache
	sweepOnce sync.Once // the export cache's sweep worker is started
	// the reports made in the background: their context (cancelled with
	// errStopping by StopWorkers), the jobs Close waits for, a token per job
	// making a PDF, and one for the job sending to a service
	jobsCtx   context.Context
	jobsStop  context.CancelCauseFunc
	jobsWG    sync.WaitGroup
	jobSlots  chan struct{}
	sendSlot  chan struct{}
	sendGrace time.Duration // tests; 0 = sendStop
	inboxes   inboxCache
	openCache openCache // Ready to approve and the bulk bar: which findings have open checks
	md        *render.Markdown
	guides    *render.Markdown // the pages of /docs, with links between them
	presence  *presence        // who has which section open in an editor
	hookOnce  sync.Once
	heartbeat time.Duration // event stream keep-alive (0 = defaultHeartbeat)
	// open event streams by username, and the most one account may hold
	// (0 = defaultMaxStreams). On the server, never in a package variable: a
	// finished test lets its server go.
	streamsMu  sync.Mutex
	streams    map[string]int
	maxStreams int
	pageSize   int          // board rows per page (0 = boardPage)
	chatLoads  atomic.Int64 // full chat reads, for tests of the poll shortcut
	flash      flashes      // one-time secrets for the page after a create
	// lastHealth is the last run of Admin › System's checks; healthRuns
	// counts runs (tests)
	lastHealth atomic.Pointer[healthAdmin]
	healthRuns atomic.Int64
	// bulkBudget is how long a bulk run starts new rows (0 = bulkTime)
	bulkBudget time.Duration
	// boardRead runs once the team board's content is read (tests)
	boardRead func()
	// the team board: leads a table page holds (0 = leadRows), the most it
	// draws (0 = leadRowsMax), the entries of a thread (0 = leadTail)
	leadPage, leadMax, leadEntries int
	// slowAfter is how long a request may take before its log line is a
	// warning (0 = defaultSlow)
	slowAfter time.Duration
	// GET /healthz: its state, how long a probe waits for the database
	// (0 = defaultHealthWait) and the read itself (nil = the database's
	// schema number; tests)
	probe       probeState
	healthWait  time.Duration
	healthProbe func() error
	// the backup download: one ZIP is built at a time (backupMu), backupIdle
	// is how long the client may take nothing while it is sent (0 =
	// defaultBackupIdle), backupBuilt is told the built file before it is
	// sent (tests)
	backupMu    sync.Mutex
	backupIdle  time.Duration
	backupBuilt func(path string)
	// uploadIdle is how long the client of an attachment's upload may send
	// nothing, and that of evidence's or a Full ZIP's download take nothing
	// (0 = defaultUploadIdle); uploadMax how long the upload of a scanner's
	// file may take in all (0 = defaultUploadMax)
	uploadIdle, uploadMax time.Duration
}

// boardPage is how many findings the board shows before "Load more".
const boardPage = 200

type link struct {
	Key          string // columns: the sort key (sets the column width)
	Label, URL   string // columns: no URL = a plain header
	Active, Desc bool
	Count        int    // status filters: findings with that status
	Keys         string // aria-keyshortcuts: a status filter's digit (its place, 1–9), a tab's letters
}

// filterKey is the digit of the filter at place i (0-based): 1 to 9, then none.
func filterKey(i int) string {
	if i < 9 {
		return strconv.Itoa(i + 1)
	}
	return ""
}

type panel struct {
	Name, Anchor, EditURL, SaveURL, PreviewURL, Raw string
	Tag                                             string // beside the name ("" = none)
	LiveURL                                         string // the read panel alone (live refresh; "" = none)
	Base, Error                                     string
	Open                                            int // open chat threads anchored here
	HTML, Current                                   template.HTML
	Conflict                                        bool // saved meanwhile by someone else: Current is theirs
	ReadOnly                                        bool // archived engagement: no Comment either
	Presence                                        presView
	Attach                                          *attachView
	Diff                                            *conflictDiff
	OutOfBand                                       bool // sent out of band (Save all's answer)
}

type page struct {
	User          config.User
	Engagements   []store.Engagement
	Eng           store.Engagement
	CanManage     bool   // a director's rights on this page: the account's, or its role in Eng
	Director      bool   // the account is a director's, whatever its role in Eng
	CanEngs       bool   // creates engagements and changes the teams they see (directors and admins)
	CanAdmin      bool   // the Admin nav item
	Nav           string // active top-bar item: "" (findings), "inbox" (the inbox and the notifications page), "templates" (the templates, a template and its history), "search", "admin" or "settings" (the user name: Settings and Developers)
	Bare          bool   // no top bar: login and first run
	Admin         adminView
	Settings      settingsView
	Archive       archiveView // the engagement is archived: read-only bar
	Error         string
	Unreadable    string // a finding file that does not parse: its path in the engagement
	engsErr       error  // the index did not give Engagements: a page that lists them fails with it
	inboxErr      error  // Inbox could not be read: a page made of it fails with it
	Rows          []index.Row
	Offset        int      // first row shown (board pages after the first)
	MoreN         int      // how many rows Load more adds
	MoreURL       string   // the next board page ("" = no more)
	TabTitle      string   // the browser tab's title before " · YARS" ("" = the engagement's name)
	ListURL       string   // the board as filtered and sorted now (live refresh)
	LiveURL       string   // the board's event stream ("" = no live refresh)
	Q             string   // the board's search
	SearchURL     string   // the board as filtered and sorted now, without q (the box supplies it)
	Finder        string   // the findings list: only what this person found
	FinderURL     string   // the list without that filter (the select supplies it)
	Finders       []string // who can be chosen there, and on the New finding form
	StatusFilters []link
	Bulk          bulkBar           // the board: bulk state change
	Summary       index.Summary     // the board: counts by status and severity, progress
	Bars          boardBars         // the board: progress and severity bars
	BarsOOB       bool              // the bars are sent out of band (after a bulk run)
	EngRows       []engRow          // the home table
	DeletedRows   []deletedRow      // … of the deleted engagements (directors and admins)
	EngShow       string            // … its filter: "", "active", "archived" or "deleted"
	FieldErrs     map[string]string // a form's errors by field name
	Columns       []link
	Outcomes      map[string]index.Outcome // the board: how the retest of a finding ended, by its ID
	RetestCol     bool                     // … it has a Retest column for them
	Finding       store.FindingRef
	Panels        []panel
	CVSS          cvssView
	Head          headView // the finding's title, status and severity
	Details       detailsView
	WF            wfView
	Inbox         inboxView
	InboxLists    inboxLists // the inbox page: one page of each list
	InboxLive     inboxLive  // … drawn, in the element that refreshes itself
	Chat          chatView
	Checks        checksView
	CloneURL      string
	CloneCmd      string // the engagements list: the main clone's command for this account (mainClone)
	Retest        *retestView
	Copy          []copyBox // New retest: what else it takes from the engagement
	IsRetest      bool
	Attach        *attachView // the finding page: its attachments
	Users         []config.User
	ExportV       exportView
	Source        store.Engagement
	Form          url.Values
	// the login lockout: the time left as m:ss ("" = none) and in
	// seconds (the countdown runs from these, not the browser's clock)
	LockLeft    string
	LockSecs    int
	Next        string      // the login page: the page to go on to (safeNext; "" = the start page)
	Tpl         tplView     // templates, the template picker
	History     historyView // a finding's history
	FromTpl     fromTplView // a finding's template: what changed since
	ETab        engTabs     // the engagement tabs (Findings, Overview, Report, Coverage, Settings)
	Overview    overviewView
	Report      reportView
	Coverage    coverageTab
	EngSettings engSettingsView
	Assets      assetsView // a finding's affected assets
	Refs        refsView   // a finding's or a template's CWE, OWASP and CVE IDs
	Dups        dupView    // possible duplicates of a finding
	Merge       mergeView  // the Merge confirm page
	Move        moveView   // the Move confirm page
	Purge       purgeView  // the Purge confirm page, from history or the server
	Delete      deleteView // the page that deletes an engagement
	CanMerge    bool       // the finding page: Merge into
	CanMove     bool       // the finding page: Move to
	Unread      int        // the notifications page: unread notifications
	LastEng     string     // a page outside an engagement: the engagement opened last in this browser ("" = none)
	Notes       notesView  // the notifications page
	Docs        docsView   // the developer docs
	Search      searchView // the Search page
	TeamBoard   teamBoardView
	Scans       scansView   // the Scans tab
	ErrPage     errPageView // an error answered as a page (errorPages)
	// Trackers is New retest's Tracker column: a finding's Jira issue, by its ID
	Trackers map[string]*trackView
}

var funcs = template.FuncMap{"join": strings.Join, "checkedIn": checkedIn, "retestLabel": workflow.RetestLabel, "withdrawnAs": withdrawnAs, "fpath": findingURL,
	"static": staticPrefix, "score": scoreText, "cleared": cleared, "byline": bylineOf, "age": age,
	"actionTag": actionTag, "actionName": actionName, "statusLabel": workflow.StatusLabel, "statusTitle": workflow.StatusTitle, "shown": workflow.Shown, "dateRange": dateRange, "colspan": colspan,
	// a read panel refetches itself when the finding changed (MCP, a push,
	// another tab); an open editor has no trigger, so it is never replaced
	"liveTrigger": func() string { return "sse:content, sse:resync, sse:poll" },
	// the Inbox's queues and the top bar's badge refetch themselves on what
	// can change a queue, a second after the last event of a burst
	"inboxTrigger": func() string { return inboxTrigger },
	// a new password's minlength, as the server checks it
	"minPassword":  func() int { return auth.MinPassword },
	"previewDelay": previewDelay,
	// simple reports whether the data folder runs the simple workflow; each
	// server sets its own (init), so any template asks {{if simple}}
	"simple": func() bool { return false },
	"filled": filledRows,
	"stepArgs": func(s stepRow, retryURL string) any {
		return struct {
			Step     stepRow
			RetryURL string
		}{s, retryURL}
	}}

// filledRows is how many of rows (a slice) hold something: an editor's empty
// row is not counted.
func filledRows(rows any) int {
	n := 0
	for v, i := reflect.ValueOf(rows), 0; v.IsValid() && i < v.Len(); i++ {
		if !v.Index(i).IsZero() {
			n++
		}
	}
	return n
}

// previewDelay is how long an editor waits after a pause in typing before
// it asks for the preview of raw: longer for a text over the Markdown
// cache's limit, which is rendered anew at every preview. It is written
// when the editor is drawn (the page runs no script expressions in a
// trigger), so it follows the text's size at open, not while typing.
func previewDelay(raw string) string {
	if len(raw) > render.MaxCached {
		return "1s"
	}
	return "300ms"
}

// colspan is how many columns the findings table has (its pick column too).
func colspan(p *page) int {
	n := len(p.Columns)
	if n == 0 {
		n = len(columns)
	}
	if p.Bulk.On {
		n++
	}
	return n
}

// log is the server's logger (Logger, or one that writes nothing).
func (s *Server) log() *slog.Logger { return logs.Or(s.Logger) }

// audit writes a line on a change that is made already.
func (s *Server) audit(actor, action, target, detail string) {
	s.Store.DB().AuditLogged(s.log(), actor, action, target, detail)
}

// findingURL is a finding's page: /e/<eng>/f/<number>.
func findingURL(eng, dir string) string { return "/e/" + eng + "/f/" + store.ShortID(dir) }

func (s *Server) init() {
	s.hookOnce.Do(func() {
		s.started = time.Now()
		s.md = render.New(render.Size)
		s.guides = render.NewGuides(len(docsTabs), guideLink)
		s.history = history.NewCache(256)
		if s.Tokens == nil && s.Store != nil && s.Store.DB() != nil {
			s.Tokens = auth.NewTokens(s.Store.DB())
			s.Tokens.Logger = s.Logger
		}
		s.wireAI()
		if s.Events == nil {
			s.Events = events.New()
		}
		s.presence = newPresence(func() *events.Hub { return s.Events })
		s.stop = make(chan struct{})
		s.jobsCtx, s.jobsStop = context.WithCancelCause(context.Background())
		s.jobSlots = make(chan struct{}, exportJobsAtOnce)
		s.sendSlot = make(chan struct{}, 1)
		if s.Store != nil {
			s.Store.OnChange(s.publishChange)
			s.Store.OnConfig(s.applyConfig)
			s.wireNotifications()
		}
	})
	if s.pageSize <= 0 {
		s.pageSize = boardPage
	}
	s.pages = map[string]*template.Template{}
	// Shared templates are parsed into every page so partial handlers can
	// execute their blocks via any page set.
	shared := []string{"templates/layout.html", "templates/partials.html", "templates/cvss.html", "templates/details.html", "templates/workflow.html", "templates/chat.html", "templates/checks.html", "templates/retest.html", "templates/board.html", "templates/assets.html", "templates/refs.html"}
	names, _ := fs.Glob(templateFS, "templates/*.html")
	own := template.FuncMap{"simple": func() bool { return s.flow().Simple }}
	for _, n := range names {
		if slices.Contains(shared, n) {
			continue
		}
		base := strings.TrimPrefix(n, "templates/")
		s.pages[base] = template.Must(template.New(base).Funcs(funcs).Funcs(own).ParseFS(templateFS, append(slices.Clone(shared), n)...))
	}
}

func (s *Server) Handler() http.Handler {
	s.init()
	// a page asked for without a session comes back after the login
	if s.Auth.LoginURL == nil {
		s.Auth.LoginURL = loginURL
	}
	if s.Auth.Box == nil {
		s.Auth.Box = s.secrets
	}

	private := http.NewServeMux()
	private.HandleFunc("GET /{$}", s.home)
	private.HandleFunc("GET /engagements", s.home)
	private.HandleFunc("GET /events", s.events)
	private.HandleFunc("GET /go", s.goEngagement)
	private.HandleFunc("GET /inbox", s.inbox)
	private.HandleFunc("GET /inbox/badge", s.inboxBadge)
	private.HandleFunc("POST /inbox/board/read", s.boardInboxRead)
	private.HandleFunc("POST /inbox/check-stale", s.inboxCheckStale)
	private.HandleFunc("POST /logout", s.logout)
	private.HandleFunc("GET /e/{eng}", s.engagement)
	private.HandleFunc("GET /e/{eng}/f/{fid}", s.finding)
	private.HandleFunc("GET /e/{eng}/f/{fid}/head", s.findingHead)
	s.routesTitle(private)
	s.routesSaveAll(private)
	s.routesEdit(private)
	s.routesCVSS(private)
	s.routesDetails(private)
	s.routesWorkflow(private)
	s.routesChat(private)
	s.routesChecks(private)
	s.routesRetest(private)
	s.routesExport(private)
	s.routesBulk(private)
	s.routesAdmin(private)
	s.routesSettings(private)
	s.routesTemplates(private)
	s.routesHistory(private)
	s.routesFromTemplate(private)
	s.routesEngTabs(private)
	s.routesAssets(private)
	s.routesRefs(private)
	s.routesAttach(private)
	s.routesMerge(private)
	s.routesMove(private)
	s.routesNotifications(private)
	s.routesDocs(private)
	s.routesTeamBoard(private)
	s.routesScans(private)
	s.routesPassword(private)
	s.routesSearch(private)
	private.HandleFunc("POST /e/{eng}/archive", s.engArchive(true))
	private.HandleFunc("POST /e/{eng}/reopen", s.engArchive(false))
	private.HandleFunc("GET /e/{eng}/delete", s.deletePage)
	private.HandleFunc("POST /e/{eng}/delete", s.deletePost)

	root := http.NewServeMux()
	root.HandleFunc("GET /login", s.loginPage)
	root.HandleFunc("POST /login", s.login)
	root.HandleFunc("GET /login/code", s.loginCodePage)
	root.HandleFunc("POST /login/code", s.loginCode)
	root.HandleFunc("GET /setup", s.setupPage)
	root.HandleFunc("POST /setup", s.setup)
	root.HandleFunc(routeHealth, s.healthz) // no login: a probe's yes or no
	root.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "GET, HEAD") // not the login's redirect
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	root.Handle("GET /static/", staticHandler())
	root.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, staticPrefix()+"/favicon.svg", http.StatusMovedPermanently)
	})
	root.Handle("/", s.Auth.Require(signedIn(private, s.mustChangeGate(s.twoFactorGate(s.errorPages(s.teamGate(routed(private))))))))
	if s.Git != nil {
		root.Handle("/git/", longLived(s.Git)) // HTTP Basic auth, no cookies; big pushes and clones take time
	}
	if s.MCP != nil {
		root.Handle("/mcp", s.lintLived(s.MCP)) // Bearer tokens, no cookies; lint and transition run every rule
	}
	// Reject cross-origin state-changing requests (CSRF, incl. login CSRF).
	// The request log is outermost: it sees the status of every layer (a
	// refused origin, a body over the limit).
	return s.logRequests(gzipHandler(secureHeaders(s.HTTPS, http.NewCrossOriginProtection().Handler(limitBody(s.firstRun(routed(root)))))))
}

// formMax caps a request body on the website, as MCP caps its requests (a
// section's text comes either way).
const formMax = 2 << 20

// limitBody refuses a body over formMax with 413 before any handler reads
// it. A body sent without a length is read up to the cap first, so a handler
// never parses half a form. A form (URL-encoded) is parsed here, and one that
// could not be read is refused (badForm): a handler's ParseForm, PostForm and
// FormValue then hold the whole form, never an empty one in its place. Git,
// MCP, the uploads (attachments, a redacted copy, a backup to restore, a
// rule's script, a scanner's file) and Save all (every open editor's text) set
// their own caps: an outer cap could not be raised inside them.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ownBodyLimit(r) || r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		tooLarge := func() { http.Error(w, "the request is larger than 2 MiB", http.StatusRequestEntityTooLarge) }
		if r.ContentLength > formMax {
			tooLarge()
			return
		}
		if r.ContentLength < 0 {
			b, err := io.ReadAll(io.LimitReader(r.Body, formMax+1))
			if err != nil {
				http.Error(w, "the request could not be read", http.StatusBadRequest)
				return
			}
			if len(b) > formMax {
				tooLarge()
				return
			}
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		}
		if r.Method == http.MethodPost && formBody(r) && badForm(w, r, r.ParseForm()) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// formBody: r's body is a URL-encoded form, which ParseForm reads (a
// multipart one is read by its own handler).
func formBody(r *http.Request) bool {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return mt == "application/x-www-form-urlencoded"
}

// badForm answers a form that could not be read (err, from ParseForm: a
// broken escape, a body cut off, more fields than Go reads) and reports
// whether it did; the handler then writes nothing. 400, or 422 to htmx,
// which would swap a 400 into the target (as bulkBad); a body over its
// handler's own cap (MaxBytesReader) 413.
func badForm(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	var big *http.MaxBytesError
	if errors.As(err, &big) {
		http.Error(w, "the request is larger than "+strconv.FormatInt(big.Limit>>20, 10)+" MiB", http.StatusRequestEntityTooLarge)
		return true
	}
	code := http.StatusBadRequest
	if r.Header.Get("HX-Request") == "true" {
		code = http.StatusUnprocessableEntity
	}
	http.Error(w, "the form could not be read", code)
	return true
}

// ownBodyLimit: the request goes to a handler that caps its body itself.
// The upload routes and Save all are matched by their exact shape (a
// section or an action may be named like their last segment).
func ownBodyLimit(r *http.Request) bool {
	p := r.URL.Path
	if strings.HasPrefix(p, "/git/") || p == "/mcp" {
		return true
	}
	if r.Method != http.MethodPost {
		return false
	}
	if p == "/admin/system/restore" || p == "/admin/rules/save" {
		return true
	}
	seg := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	upload := len(seg) == 5 && seg[0] == "e" && seg[2] == "f" && seg[4] == "attachments" // POST /e/{eng}/f/{fid}/attachments
	redact := len(seg) == 7 && seg[0] == "e" && seg[2] == "f" && seg[4] == "attachments" && seg[6] == "redact"
	saveAll := len(seg) == 5 && seg[0] == "e" && seg[2] == "f" && seg[4] == "save-all" // POST /e/{eng}/f/{fid}/save-all
	// POST /e/{eng}/report/attachments and …/{name}/redact
	report := len(seg) >= 4 && seg[0] == "e" && seg[2] == "report" && seg[3] == "attachments" && (len(seg) == 4 || len(seg) == 6 && seg[5] == "redact")
	scans := len(seg) == 4 && seg[0] == "e" && seg[2] == "scans" && seg[3] == "import" // POST /e/{eng}/scans/import
	return upload || redact || saveAll || report || scans
}

func (s *Server) render(w http.ResponseWriter, name string, p *page) {
	s.renderStatus(w, http.StatusOK, name, p)
}

func (s *Server) renderStatus(w http.ResponseWriter, status int, name string, p *page) {
	s.keepEng(w, p, status)
	s.execStatus(w, status, name, "layout", p)
}

// lastEngCookie keeps, in the browser, the engagement whose page was shown
// last: a page outside any engagement shows it in the picker and sends
// Findings (f) to its list (base reads it back as page.LastEng).
const lastEngCookie = "yars_eng"

// keepEng remembers p's engagement when p is a signed-in engagement page
// that opened (not an error page).
func (s *Server) keepEng(w http.ResponseWriter, p *page, status int) {
	if p.Eng.ID == "" || p.User.Username == "" || status >= 400 || !store.ValidID(p.Eng.ID) {
		return
	}
	secure := s.Auth != nil && s.Auth.Secure
	http.SetCookie(w, &http.Cookie{Name: lastEngCookie, Value: p.Eng.ID, Path: "/", MaxAge: 365 * 24 * 3600, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: secure})
}

func (s *Server) exec(w http.ResponseWriter, name, tmpl string, data any) {
	s.execStatus(w, http.StatusOK, name, tmpl, data)
}

// execStatus renders into a buffer first so headers and status are only
// written once the template succeeded.
func (s *Server) execStatus(w http.ResponseWriter, status int, name, tmpl string, data any) {
	s.execAll(w, status, name, drawn{tmpl, data})
}

// drawn is one template of an answer and its data.
type drawn struct {
	tmpl string
	data any
}

// execAll answers several templates of page name one after the other (Save
// all's), as execStatus answers one.
func (s *Server) execAll(w http.ResponseWriter, status int, name string, all ...drawn) {
	var buf bytes.Buffer
	for _, d := range all {
		if err := s.pages[name].ExecuteTemplate(&buf, d.tmpl, d.data); err != nil {
			s.log().Error("template error", "req", w.Header().Get(logs.HeaderID), "page", name, "template", d.tmpl, "err", err)
			internalError(w)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	buf.WriteTo(w)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var d *workflow.Denied
	if errors.As(err, &d) {
		http.Error(w, d.Reason, http.StatusForbidden)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, nil)
		return
	}
	if errors.Is(err, store.ErrArchived) {
		http.Error(w, store.ErrArchived.Error(), http.StatusForbidden)
		return
	}
	if errors.Is(err, store.ErrBusy) {
		http.Error(w, store.ErrBusy.Error(), http.StatusConflict)
		return
	}
	// the request's ID is on the response already (logRequests): the line
	// and the page name the same request
	s.log().Error("request failed", "req", w.Header().Get(logs.HeaderID), "err", err)
	internalError(w)
}

func canManage(u config.User) bool { return workflow.AtLeast(u, "director") }

// in is the request's account with the role it has on eng's team: what a page
// of eng asks for before it shows or does what a role may.
func (s *Server) in(r *http.Request, eng string) config.User {
	return s.Store.In(auth.UserFrom(r.Context()), eng)
}

// team are the accounts a page of eng offers (Store.Team). One that cannot be
// read offers nobody: what is chosen already stays on the page.
func (s *Server) team(eng string) []config.User {
	team, err := s.Store.Team(eng, s.Auth.Users())
	if err != nil {
		s.log().Error("the team is not read", "eng", eng, "err", err)
	}
	return team
}

// usernames are the names of the accounts that are not disabled.
func usernames(users []config.User) []string {
	var out []string
	for _, u := range users {
		if !u.Disabled {
			out = append(out, u.Username)
		}
	}
	return out
}

// canEngs: directors and admins create engagements and change the teams of
// those they see, as the store allows (Admin › Engagements did this before the
// list). Archive, reopen and an engagement's details stay with directors and
// the engagement's leads.
func canEngs(u config.User) bool { return store.MayCreate(u) }

// conf is the current configuration.
func (s *Server) conf() config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.Cfg
}

// flow is the data folder's workflow: the store's (fixed when it was
// created), or the configuration's on a server without one.
func (s *Server) flow() workflow.Flow {
	if s.Store != nil {
		return s.Store.Flow()
	}
	return workflow.FlowOf(s.conf())
}

// setConfig applies a configuration to the store (which the MCP server
// reads), which hands it to the pages and the style rules (applyConfig) in
// order with every other one.
func (s *Server) setConfig(c config.Config) {
	s.Store.SetConfig(c)
}

// applyConfig is a configuration the store took (Admin › Structure, or a
// git push to the main repo) on the pages and the style rules.
func (s *Server) applyConfig(c config.Config) {
	s.cfgMu.Lock()
	s.Cfg = c
	s.cfgMu.Unlock()
	if s.Rules != nil {
		s.Rules.SetConfig(c)
	}
}

func author(u config.User) gitrepo.Author { return store.AuthorOf(u) }

// base builds the common page data; eng may be "" for pages outside an engagement.
func (s *Server) base(r *http.Request, eng string) (*page, error) {
	u := auth.UserFrom(r.Context())
	vis, err := s.Store.Visible(u)
	if err != nil {
		return nil, err
	}
	// The engagement menu and the badges come from the index and the
	// database: when they cannot be read the page still opens without them
	// (the error is logged); a page that needs the index fails on its own.
	engs, err := s.Index.EngagementsFor(vis) // cached with the index
	if err != nil {
		s.log().Error("the engagements are not read from the index", "user", u.Username, "err", err)
	}
	p := &page{User: u, Engagements: engs, CanManage: canManage(s.Store.In(u, eng)), Director: canManage(u), CanEngs: canEngs(u), CanAdmin: canAdmin(u), engsErr: err, inboxErr: err}
	if err == nil {
		if err := s.badges(p, u, engs); err != nil {
			s.log().Error("the inbox badges are not read", "user", u.Username, "err", err)
			p.Inbox, p.inboxErr = inboxView{}, err
		}
	}
	// outside an engagement: the one last opened here, if the user still sees it
	if c, err := r.Cookie(lastEngCookie); eng == "" && err == nil && slices.ContainsFunc(engs, func(e store.Engagement) bool { return e.ID == c.Value }) {
		p.LastEng = c.Value
	}
	if eng != "" {
		i := slices.IndexFunc(engs, func(e store.Engagement) bool { return e.ID == eng })
		if i >= 0 {
			p.Eng = engs[i]
		} else if p.Eng, err = s.Store.Engagement(eng); err != nil {
			return nil, err
		}
		if p.Eng.Archived {
			p.Archive = s.archiveOf(p.Eng.ID, p.CanManage)
		}
	}
	return p, nil
}

// badges reads the inbox the top bar counts: the queues, less findings
// waiting on open checks, the team board and the notices.
func (s *Server) badges(p *page, u config.User, engs []store.Engagement) error {
	var err error
	if p.Inbox, err = s.inboxFor(u, engs); err != nil {
		return err
	}
	if p.Inbox, err = s.withoutOpenChecks(p.Inbox); err != nil {
		return err
	}
	// a copy of the cached view: the board and the notices are read now
	if p.Inbox.Board, p.Inbox.BoardTotal, err = s.boardInbox(u, engs); err != nil {
		return err
	}
	p.Inbox.Notes, p.Inbox.NotesTotal, err = s.notesInbox(u, engs)
	return err
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "login.html", &page{Bare: true, Next: safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	// a disabled account gets the same answer as a wrong password
	tok, pending, ok := s.Auth.Start(r.FormValue("username"), r.FormValue("password"))
	// the page to go on to: the form's field is the client's, so it is judged
	// again here (safeNext); it goes into no log line
	next := safeNext(r.FormValue("next"))
	if !ok {
		s.Auth.LogFailedLogin("login", r.FormValue("username"), r)
		// the username stays filled in (never the password)
		form := url.Values{"username": {r.FormValue("username")}}
		p := &page{Bare: true, Error: "Wrong username or password", Form: form, Next: next}
		s.showLock(p, r.FormValue("username"))
		s.renderStatus(w, http.StatusUnauthorized, "login.html", p)
		return
	}
	if pending != "" {
		s.setPending(w, pending)
		http.Redirect(w, r, loginPath("/login/code", next), http.StatusSeeOther)
		return
	}
	s.Auth.SetCookie(w, tok)
	if next == "" {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// showLock puts the rest of username's lockout on a login page.
func (s *Server) showLock(p *page, username string) {
	if until, locked := s.Auth.LockedUntil(username); locked {
		left := time.Until(until)
		p.LockLeft, p.LockSecs = lockLeft(left), max(int(left.Round(time.Second).Seconds()), 0)
	}
}

// lockLeft shows the rest of a lockout as m:ss.
func lockLeft(d time.Duration) string {
	sec := max(int(d.Round(time.Second).Seconds()), 0)
	ss := strconv.Itoa(sec % 60)
	if len(ss) < 2 {
		ss = "0" + ss
	}
	return strconv.Itoa(sec/60) + ":" + ss
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.CookieName); err == nil {
		s.Auth.Logout(c.Value)
	}
	s.Auth.ClearCookie(w)
	http.SetCookie(w, &http.Cookie{Name: lastEngCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.Auth.Secure})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	p, err := s.base(r, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	if s.Git != nil {
		all, err := s.clonesAll(p.User)
		if err != nil {
			s.fail(w, err)
			return
		}
		p.CloneURL = s.gitBase(r) + "/git/yars"
		p.CloneCmd = mainClone(p.CloneURL, all, p.Engagements)
	}
	if err = s.engList(p, r.URL.Query().Get("show")); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "engagements.html", p)
}

// mainClone is the command that clones the main repository at url with the
// engagements engs (those the account sees), each on main. git stops a
// recursive clone at the first submodule the account may not fetch (404), so
// only an account that may fetch every one its main repository names (all,
// clonesAll) clones recursively; the others check out their own by path.
// Each line but the last ends with &&: a paste stops at the first failure (a
// clone refused, a yars folder in the way) instead of running the rest in
// the current folder.
func mainClone(url string, all bool, engs []store.Engagement) string {
	const onMain = " &&\ngit submodule foreach -q git switch -q main"
	switch {
	case all:
		return "git clone --recurse-submodules " + url + " && cd yars" + onMain
	case len(engs) == 0:
		return "git clone " + url
	}
	return "git clone " + url + " && cd yars &&\ngit submodule update --init " + engPaths(engs) + onMain
}

// mainCloneLine is mainClone on one line, into findings/, for Developers ›
// Git (which puts the engagements on main on a line of its own, run in
// findings/).
func mainCloneLine(url string, all bool, engs []store.Engagement) string {
	switch {
	case all:
		return "git clone --recurse-submodules " + url + " findings && cd findings"
	case len(engs) == 0:
		return "git clone " + url + " findings && cd findings"
	}
	return "git clone " + url + " findings && cd findings && git submodule update --init " + engPaths(engs)
}

// engPaths are the engagements' folders in the main repository.
func engPaths(engs []store.Engagement) string {
	paths := make([]string, len(engs))
	for i, e := range engs {
		paths[i] = "engagements/" + e.ID
	}
	return strings.Join(paths, " ")
}

// gitBase is the server's address for the clone and MCP addresses a page
// shows: config.yaml's base_url when it is set (read per request: it can
// change while the server runs). Without it the scheme is the server's own
// (--https, or a certificate) and the host is the request's Host header; no
// X-Forwarded-Proto is read, since any client can send one.
func (s *Server) gitBase(r *http.Request) string {
	if b := s.conf().BaseURL; b != "" {
		return b
	}
	scheme := "http"
	if s.HTTPS || r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) goEngagement(w http.ResponseWriter, r *http.Request) {
	eng := r.URL.Query().Get("eng")
	if !store.ValidID(eng) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/e/"+eng, http.StatusSeeOther)
}

var columns = []struct{ Key, Label string }{
	{"id", "ID"}, {"title", "Title"}, {"severity", "Severity"}, {"cvss", "CVSS"}, {"status", "Status"}, {"chat", "Chat"}, {"author", "Author"}, {"reviewers", "Reviewers"},
}

func (s *Server) engagement(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	p, err := s.engPage(r, eng, nil)
	if err != nil {
		s.fail(w, err)
		return
	}
	if r.Header.Get("HX-Request") == "true" {
		if r.URL.Query().Has("offset") {
			s.exec(w, "engagement.html", "finding_rows", p)
			return
		}
		if r.Header.Get("HX-Trigger") == "findings" {
			// the list refreshing itself (live): the progress panel too
			p.BarsOOB = true
			s.exec(w, "engagement.html", "findings_ran", p)
			return
		}
		s.exec(w, "engagement.html", "findings", p)
		return
	}
	if s.Git != nil {
		p.CloneURL = s.gitBase(r) + "/git/e/" + p.Eng.ID
	}
	if err := s.tabsFor(p, "findings"); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "engagement.html", p)
}

// engPage is an engagement's findings list as the URL's query filters and
// sorts it, with the bulk bar of an open engagement. The keep rows (those a
// bulk run just changed) stay in the list whatever their status now, and the
// first page runs long enough to show them.
func (s *Server) engPage(r *http.Request, eng string, keep map[string]bool) (*page, error) {
	p, err := s.base(r, eng)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	if keep == nil {
		// a Load more after a run: the same list as the run's page
		for _, d := range q["keep"] {
			if store.ValidID(d) && len(keep) < maxBulkIDs {
				if keep == nil {
					keep = map[string]bool{}
				}
				keep[d] = true
			}
		}
	}
	drawn := q.Get("retest") // Load more: whether its list has the Retest column
	q.Del("keep")            // filter, sort and bar links start a fresh list
	q.Del("retest")
	// the search, trimmed and cut, travels in every link as it is used
	text := searchText(q.Get("q"))
	setOrDel(q, "q", text)
	setOrDel(q, "found_by", q.Get("found_by")) // the select sends an empty one for everybody
	// the status filter is the shown state: signed off apart from verification
	query := index.Query{EngID: eng, Shown: q.Get("status"), Severity: q.Get("severity"),
		Author: q.Get("author"), Finder: q.Get("found_by"), Sort: q.Get("sort"), Desc: q.Get("desc") == "1", Keep: keep, Text: text}
	rows, err := s.Index.Rows(query)
	if err != nil {
		return nil, err
	}
	mk := func(mod func(url.Values)) string {
		v := url.Values{}
		for k, x := range q {
			v[k] = x
		}
		v.Del("offset")
		mod(v)
		if e := v.Encode(); e != "" {
			return "/e/" + eng + "?" + e
		}
		return "/e/" + eng
	}
	// one page of the filtered, sorted rows; "Load more" appends the next
	off, _ := strconv.Atoi(q.Get("offset"))
	off = min(max(off, 0), len(rows))
	end := min(off+s.pageSize, len(rows))
	for i := end; i < len(rows); i++ {
		if keep[rows[i].Dir] {
			end = i + 1
		}
	}
	p.Rows, p.Offset, p.MoreN = rows[off:end], off, min(s.pageSize, len(rows)-end)
	p.ListURL = mk(func(url.Values) {})
	p.Q, p.SearchURL = text, mk(func(v url.Values) { v.Del("q") })
	p.Finder, p.FinderURL = query.Finder, mk(func(v url.Values) { v.Del("found_by") })
	if p.Finders, err = s.findersOf(eng, query.Finder); err != nil {
		return nil, err
	}
	p.LiveURL = "/events?" + url.Values{"eng": {eng}}.Encode()
	// the Retest column is decided from the whole engagement, not the rows
	// here, so that a filter and the live refresh have it too
	if p.Outcomes, err = s.outcomes(r, eng); err != nil {
		return nil, err
	}
	p.RetestCol = len(p.Outcomes) > 0
	if q.Has("offset") && drawn != "" {
		// rows for a list drawn earlier: its columns, whatever ended since
		p.RetestCol = drawn == "1"
	}
	if end < len(rows) {
		p.MoreURL = mk(func(v url.Values) {
			v.Set("offset", strconv.Itoa(end))
			v.Set("retest", map[bool]string{true: "1", false: "0"}[p.RetestCol])
			for _, d := range slices.Sorted(maps.Keys(keep)) {
				v.Add("keep", d)
			}
		})
	}
	if p.Summary, err = s.Index.Summary(eng); err != nil {
		return nil, err
	}
	p.Bars = barsOf(p.Summary)
	f := s.flow()
	// the workflow's own states, in its order (the simple one: no
	// verification, no signed off), so the digits follow them
	for _, st := range append([]string{""}, f.ShownAll()...) {
		label, n, key := workflow.StatusTitle(st), p.Summary.ByShown[st], st
		if st == "" {
			label, n, key = "All", p.Summary.Total, "all"
		}
		// the key names the link's id (flt-…), so focus stays on it after the swap
		p.StatusFilters = append(p.StatusFilters, link{Key: key, Label: label, Active: st == query.Shown, Count: n,
			URL: mk(func(v url.Values) { setOrDel(v, "status", st) }), Keys: filterKey(len(p.StatusFilters))})
	}
	cols := columns
	if p.Eng.Type == "retest" {
		p.IsRetest = true
		cols = append(append(slices.Clone(columns[:5]), struct{ Key, Label string }{"result", "Result"}), columns[5:]...)
		p.Source = s.sourceOf(p)
	}
	if p.RetestCol {
		i := slices.IndexFunc(cols, func(c struct{ Key, Label string }) bool { return c.Key == "chat" }) // after Status, or Result
		cols = slices.Insert(slices.Clone(cols), i, struct{ Key, Label string }{"retest", "Retest"})
	}
	if !f.HasReviewers() {
		// no reviewers: no Reviewers column (finding_rows leaves its cell out)
		cols = slices.DeleteFunc(slices.Clone(cols), func(c struct{ Key, Label string }) bool { return c.Key == "reviewers" })
	}
	for _, c := range cols {
		c := c
		if c.Key == "retest" { // the list is not sorted by it: no link
			p.Columns = append(p.Columns, link{Key: c.Key, Label: c.Label})
			continue
		}
		active := c.Key == query.Sort || (query.Sort == "" && c.Key == "id")
		desc := active && !query.Desc
		if c.Key == "chat" && !active {
			desc = true // most open threads first
		}
		p.Columns = append(p.Columns, link{Key: c.Key, Label: c.Label, Active: active, Desc: query.Desc,
			URL: mk(func(v url.Values) {
				v.Set("sort", c.Key)
				setOrDel(v, "desc", map[bool]string{true: "1"}[desc])
			})})
	}
	if !p.Eng.Archived {
		v := url.Values{}
		for k, x := range q {
			v[k] = x
		}
		v.Del("offset")
		p.Bulk = s.bulkBarFor(p.User, eng, v.Encode(), p.Rows)
	}
	return p, nil
}

// findersOf are the people who found eng's findings, withdrawn ones too, and
// chosen, the one the list is filtered by, who may have found nothing.
func (s *Server) findersOf(eng, chosen string) ([]string, error) {
	var out []string
	for _, status := range []string{"", workflow.Withdrawn} {
		rows, err := s.Index.Rows(index.Query{EngID: eng, Status: status})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r.Finders) > 0 {
				out = append(out, r.Finders...)
			} else {
				out = append(out, r.Author)
			}
		}
	}
	out = append(out, chosen)
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(n string) bool { return n == "" }), nil
}

// maxSearch is the longest search the findings list and the Search page take,
// in characters.
const maxSearch = 200

// searchText is the text typed into a search box as it is used: trimmed and
// cut to maxSearch.
func searchText(q string) string {
	q = strings.TrimSpace(q)
	if r := []rune(q); len(r) > maxSearch {
		q = strings.TrimSpace(string(r[:maxSearch]))
	}
	return q
}

func setOrDel(v url.Values, k, val string) {
	if val == "" {
		v.Del(k)
	} else {
		v.Set(k, val)
	}
}

// anchor is a section's id suffix: its name in lower case, letters, marks
// and digits of any script kept, every other run of characters one dash, with
// no length cut (store.Slug, which names folders, keeps ASCII only and cuts
// at 40, so names in other scripts and long names shared an anchor).
func anchor(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) { // marks: vowel signs, accents
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	if out := strings.TrimSuffix(b.String(), "-"); out != "" {
		return out
	}
	return "section"
}

// renderMD renders Markdown through the shared cache (sections, chat and
// preview).
func (s *Server) renderMD(src string) template.HTML { return s.md.HTML(src) }

// sectionNames lists the finding's sections in file order, followed by
// configured sections the file lacks.
func (s *Server) sectionNames(ref store.FindingRef) []string {
	var names []string
	seen := map[string]bool{}
	for _, sec := range ref.F.Sections {
		names = append(names, sec.Name)
		seen[sec.Name] = true
	}
	for _, n := range s.conf().Sections {
		if !seen[n] {
			names = append(names, n)
		}
	}
	return names
}

func (s *Server) panelFor(ref store.FindingRef, name string) panel {
	body, _ := ref.F.Section(name)
	p := panel{Name: name, Anchor: anchor(name), Raw: strings.Trim(body, "\n"), Base: store.BodyHash(body)}
	if strings.TrimSpace(body) != "" {
		p.HTML = s.linkAttachments(s.renderMD(body), ref)
	}
	p.Presence = presView{URL: presURL(ref, name)}
	base := findingURL(ref.EngID, ref.Dir) + "/s/" + url.PathEscape(name)
	p.EditURL, p.SaveURL, p.LiveURL = base+"/edit", base, s.liveURL(base, ref)
	p.PreviewURL = "/e/" + ref.EngID + "/preview?" + url.Values{"f": {ref.Dir}, "s": {name}}.Encode()
	return p
}

// liveKey identifies what a finding's read panels show: its file, status
// and whether its engagement is archived. A live refresh that sends the key
// its panel was drawn with gets 204 (nothing to swap) while it holds, so a
// push to another finding or a poll tick costs no rendering.
func (s *Server) liveKey(ref store.FindingRef) string {
	return store.BodyHash(ref.Hash + "\x00" + ref.F.Meta.Status + "\x00" + workflow.Shown(ref.F.Meta) + "\x00" + strconv.FormatBool(s.Store.Archived(ref.EngID)))
}

// unchanged answers 204 to a live refresh whose panel is still current. A
// section panel's key also holds its open-thread count (o), which a chat
// message changes without changing the file, and the head's its template's
// newest version and the one dismissed (t), which a save of the template and
// a Dismiss change, and the Jira issue and status it shows (k).
func (s *Server) unchanged(w http.ResponseWriter, r *http.Request, ref store.FindingRef) bool {
	q := r.URL.Query()
	if h := q.Get("h"); h == "" || h != s.liveKey(ref) {
		return false
	}
	if o := q.Get("o"); o != "" && o != strconv.Itoa(s.openIn(r, ref, r.PathValue("section"))) {
		return false
	}
	if t := q.Get("t"); t != "" {
		if l, err := s.Store.TemplateLink(ref); err != nil || t != l.Key() {
			return false
		}
	}
	if k := q.Get("k"); k != "" && k != trackerKey(s.tracked(ref)) {
		return false
	}
	w.WriteHeader(http.StatusNoContent)
	return true
}

// setOpen sets a section panel's open-thread count, which its live
// refresh compares too.
func (p *panel) setOpen(n int) {
	p.Open = n
	if p.LiveURL != "" {
		p.LiveURL += "&o=" + strconv.Itoa(n)
	}
}

// liveURL is a read panel's refresh URL, with the key it is drawn for.
func (s *Server) liveURL(view string, ref store.FindingRef) string {
	return view + "?live=1&h=" + s.liveKey(ref)
}

// headView is the finding page's title column: it refreshes itself when the
// finding changes (a new title or severity by MCP or a push, a status).
// With Editing it is the title editor in its place (title.go).
type headView struct {
	EngID, EngName, LiveURL string
	Meta                    finding.Meta
	CVSS                    cvssView // the severity pill
	// Lead is the team board's lead the finding was made from ("L-004") and
	// LeadURL the board with it open; "" for a finding without one (its slot
	// stays, empty).
	Lead, LeadURL string
	// Retest is how the latest finished retest the viewer can see ended; nil
	// leaves its slot empty
	Retest *outcomeView
	// Track is the Jira issue it was sent to last; nil leaves its slot empty
	Track *trackView
	// Tpl is the template the finding was made from, and its version
	Tpl tplChip
	// EditURL opens the title editor (a double-click on the title, More ›
	// Rename); "" when the viewer may not change the finding (locked).
	EditURL string
	// OOB: the head's own answer (a live refresh, Cancel, a save), which
	// sends More's Rename, Edit all and Save all along out of band, so they
	// follow a lock as the double-click does; the page draws them in More
	// itself
	OOB bool
	// SaveAllURL is More › Save all's ("" when locked, as EditURL)
	SaveAllURL string
	// OutOfBand: the head or title editor is itself sent out of band (Save
	// all's answer, which swaps nothing in its own place)
	OutOfBand bool
	// the title editor: the title in its box (as typed, after a refusal),
	// the base it is saved against (store.TitleHash), a conflict or
	// refusal, and where Save and Cancel go
	Editing            bool
	Title, Base, Error string
	SaveURL, ViewURL   string
}

// outcomeView is a finished retest of the finding: its copy's page and its
// result.
type outcomeView struct{ URL, Result string }

// outcomes is Index.Outcomes of the retests that r's user can see.
func (s *Server) outcomes(r *http.Request, eng string) (map[string]index.Outcome, error) {
	vis, err := s.Store.Visible(auth.UserFrom(r.Context()))
	if err != nil {
		return nil, err
	}
	return s.Index.Outcomes(eng, vis)
}

func (s *Server) headFor(r *http.Request, ref store.FindingRef, engName string) headView {
	fu := findingURL(ref.EngID, ref.Dir)
	h := headView{EngID: ref.EngID, EngName: engName, LiveURL: s.liveURL(fu+"/head", ref), Meta: ref.F.Meta, CVSS: s.cvssPanel(ofFinding(ref))}
	if !s.locked(r, ref) {
		h.EditURL, h.SaveAllURL = fu+"/title/edit", fu+"/save-all"
	}
	// read by the finding's own engagement and ID: a retest's copy has another
	// engagement, and no lead
	if lead, err := s.Store.LeadOf(ref.EngID, ref.F.Meta.ID, auth.UserFrom(r.Context())); err == nil && lead != "" {
		h.Lead, h.LeadURL = lead, boardQuery{}.url(ref.EngID, lead)
	}
	if os, err := s.outcomes(r, ref.EngID); err != nil {
		s.log().Error("the retest outcomes are not read", "eng", ref.EngID, "finding", ref.F.Meta.ID, "err", err)
	} else if o, ok := os[ref.F.Meta.ID]; ok {
		h.Retest = &outcomeView{URL: findingURL(o.EngID, o.Dir), Result: o.Result}
	}
	if l, err := s.Store.TemplateLink(ref); err != nil {
		s.log().Error("the finding's template is not read", "eng", ref.EngID, "finding", store.LogID(ref.F.Meta.ID), "err", err)
	} else if l.Slug != "" {
		h.Tpl = tplChipOf(l, fu)
		h.Tpl.Warn = s.tplMark(ref, l)
		h.LiveURL += "&t=" + l.Key()
	}
	h.Track = s.tracked(ref)
	h.LiveURL += "&k=" + trackerKey(h.Track)
	return h
}

// findingHead answers the title column alone (live refresh).
func (s *Server) findingHead(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.liveRef(w, r)
	if !ok {
		return
	}
	e, err := s.Store.Engagement(ref.EngID)
	if err != nil {
		s.fail(w, err)
		return
	}
	h := s.headFor(r, ref, e.Name)
	h.OOB = true
	s.exec(w, "finding.html", "finding_head", h)
}

func (s *Server) finding(w http.ResponseWriter, r *http.Request) {
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err == nil {
		s.markFindingRead(r, ref)
	}
	var d wfDenial
	if js := s.flash.take(r, "wfdenied"); js != "" && json.Unmarshal([]byte(js), &d) == nil && d.Path == r.URL.Path {
		s.renderFindingDenied(w, r, http.StatusOK, d.Error, &d)
		return
	}
	if err == nil {
		if to := s.mergedInto(r, ref); to != "" {
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		if to, ok := s.movedTo(r); ok {
			http.Redirect(w, r, findingURL(to.EngID, to.Dir), http.StatusSeeOther)
			return
		}
		if m, ok := s.moveWaits(r); ok {
			http.Redirect(w, r, findingURL(m.FromEng, m.FromDir)+"/move", http.StatusSeeOther)
			return
		}
	}
	s.renderFinding(w, r, http.StatusOK, "")
}

// movedTo is where the finding of r's path was moved to, for one that is not
// there any more. A viewer who may not see that place gets the answer of a
// finding that never was.
func (s *Server) movedTo(r *http.Request) (store.FindingRef, bool) {
	eng, fid := r.PathValue("eng"), r.PathValue("fid")
	if _, err := s.Store.Finding(eng, fid); !errors.Is(err, store.ErrNotFound) {
		return store.FindingRef{}, false
	}
	return s.Store.MovedTo(auth.UserFrom(r.Context()), eng, fid)
}

// sourceParam on a finding's address opens the finding itself where its
// page would lead on to the finding it was merged into.
const sourceParam = "source"

// mergedInto is where the page of src, the finding in r's path, leads instead:
// the finding it was merged into, or "". A merge on the website withdraws
// the source with the reason "merged into <ID>" and writes a merge event
// naming the source into the target's chat (Store.Merge). The database
// records the pair too (the type Duplicate), but a duplicate made by hand
// does not lead on, so the reason and the event are asked for: a reason typed
// by hand has no such event. The target is a finding of the same engagement, or
// of the one it was moved to since, that the viewer may see (atOrMoved) and that
// is not withdrawn: one step, never a chain. The team gate has passed, so a
// stranger never gets here.
func (s *Server) mergedInto(r *http.Request, src store.FindingRef) string {
	if r.URL.Query().Has(sourceParam) || src.F.Meta.Status != workflow.Withdrawn || src.F.Meta.Withdrawn == nil {
		return ""
	}
	id, ok := strings.CutPrefix(src.F.Meta.Withdrawn.Reason, "merged into ")
	if !ok || !store.ValidID(id) {
		return ""
	}
	dst, ok := s.atOrMoved(src.EngID, id, auth.UserFrom(r.Context()))
	if !ok || dst.EngID == src.EngID && dst.Dir == src.Dir || !workflow.Active(dst.F.Meta.Status) {
		return ""
	}
	msgs, err := s.Store.DB().Messages(src.EngID, id) // a move leaves the event with the old number
	if err != nil || !slices.ContainsFunc(msgs, func(m chat.Message) bool { return m.Event == store.EventMerge && m.Text == src.F.Meta.ID }) {
		return ""
	}
	return findingURL(dst.EngID, dst.Dir)
}

// markFindingRead marks the viewer's notices of the finding ref read: its page
// is being opened. It runs before the page is built, since
// the page's top bar counts the unread notices. Only the full page calls
// it, never a part a live event or the poll fetches (a hidden tab would
// clear notices nobody saw), and a browser's prefetch marks nothing. The
// team gate has passed; a finding that cannot be read marks nothing, and a
// failure only leaves the notices unread.
func (s *Server) markFindingRead(r *http.Request, ref store.FindingRef) {
	d := s.Store.DB()
	if d == nil || prefetch(r) {
		return
	}
	u := auth.UserFrom(r.Context())
	if err := d.MarkFindingRead(u.Username, ref.EngID, ref.F.Meta.ID); err != nil {
		s.log().Error("notifications not marked read", "user", u.Username, "eng", ref.EngID, "finding", ref.F.Meta.ID, "err", err)
	}
}

// prefetch tells a request the browser makes ahead of a click (Sec-Purpose,
// and the older Purpose and X-Moz headers): nobody is reading the page yet.
func prefetch(r *http.Request) bool {
	for _, h := range []string{"Sec-Purpose", "Purpose", "X-Purpose", "X-Moz"} {
		if strings.Contains(strings.ToLower(r.Header.Get(h)), "prefetch") || strings.Contains(strings.ToLower(r.Header.Get(h)), "prerender") {
			return true
		}
	}
	return false
}

// renderFinding renders the full finding page, optionally with an error
// banner.
func (s *Server) renderFinding(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	s.renderFindingDenied(w, r, status, errMsg, nil)
}

// renderFindingDenied is renderFinding with a denied workflow action's
// reason panel open again, holding the reason typed (d may be nil).
func (s *Server) renderFindingDenied(w http.ResponseWriter, r *http.Request, status int, errMsg string, d *wfDenial) {
	eng := r.PathValue("eng")
	p, err := s.base(r, eng)
	if err != nil {
		s.fail(w, err)
		return
	}
	var bad *store.UnreadableError
	if p.Finding, err = s.Store.Finding(eng, r.PathValue("fid")); errors.As(err, &bad) {
		// a file put on the server past the push checks: say which and why
		p.Unreadable = "findings/" + bad.Dir + "/finding.md"
		p.Error = bad.Err.Error()
		p.TabTitle = bad.Dir
		s.renderStatus(w, http.StatusUnprocessableEntity, "unreadable.html", p)
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	p.Error = errMsg
	p.Tpl.CanEdit = canEditTemplates(p.User)
	stamp := s.chatStamp(p.Finding)
	msgs, err := s.loadChat(r, p.Finding)
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Chat = s.chatFor(p.Finding, msgs, stamp, false, s.hiddenFor(r, p.Finding), p.User)
	locked := s.locked(r, p.Finding)
	for _, n := range s.sectionNames(p.Finding) {
		pn := s.panelFor(p.Finding, n)
		pn.Presence = s.presenceFor(r, p.Finding, n)
		pn.setOpen(p.Chat.BySection[n])
		pn.ReadOnly = p.Archive.On
		if locked {
			pn.EditURL = ""
		}
		p.Panels = append(p.Panels, pn)
	}
	p.CVSS = s.cvssPanel(ofFinding(p.Finding))
	p.CVSS.Locked = locked
	p.Head = s.headFor(r, p.Finding, p.Eng.Name)
	p.Details = s.detailsFor(ofFinding(p.Finding), nil)
	p.Details.Locked = locked
	p.Assets = s.assetsFor(p.Finding, nil)
	p.Assets.Locked = locked
	p.Refs = s.refsFor(ofFinding(p.Finding))
	p.Refs.Locked = locked
	p.CanMerge, p.CanMove = s.canMerge(r, p.Finding), s.canMove(r, p.Finding)
	if p.Dups, err = s.dupsFor(r, p.Finding); err != nil {
		s.fail(w, err)
		return
	}
	p.Dups.Side = true
	p.Retest = s.retestFor(r, p.Finding)
	if p.Attach, err = s.attachFor(r, p.Finding); err != nil {
		s.fail(w, err)
		return
	}
	// fast rule errors also block submit/approve; show them in the bar
	p.WF, p.Checks = s.wfGated(r, p.Finding)
	if d != nil {
		p.WF.reopen(d)
	}
	p.TabTitle = p.Finding.F.Meta.ID + " " + p.Finding.F.Meta.Title
	s.renderStatus(w, status, "finding.html", p)
}
