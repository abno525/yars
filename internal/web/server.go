// Package web serves the YARS UI: html/template pages with htmx partials.
package web

import (
	"context"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/events"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/mcp"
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
	// MCPFile sends the file of an export to a token (mcp.ExportFileRoute); it
	// comes with MCP.
	MCPFile http.Handler
	// HTTPS: the site is served over HTTPS (TLS here or at a proxy), so
	// responses carry Strict-Transport-Security.
	HTTPS bool
	// SetupCode is the code /setup asks for before it makes the first
	// account (NewSetupCode; yars serve prints it while no account exists).
	// "" makes no first account at all: an empty code is never accepted.
	SetupCode string
	// Events carries live changes to open pages (GET /events); created by
	// Handler when nil. Whoever else changes data publishes to the same hub.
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
	sends     sendLocks     // the findings being sent to a service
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
	// (0 = defaultUploadIdle)
	uploadIdle time.Duration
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
	shared := []string{"templates/layout.html", "templates/partials.html", "templates/cvss.html", "templates/details.html", "templates/workflow.html", "templates/chat.html", "templates/checks.html", "templates/retest.html", "templates/progress.html", "templates/assets.html", "templates/refs.html", "templates/lists.html"}
	names, _ := fs.Glob(templateFS, "templates/*.html")
	own := template.FuncMap{"simple": func() bool { return s.flow().Simple }}
	const adminParts = "templates/admin_" // a file per tab of admin.html, no pages of their own
	for _, n := range names {
		if slices.Contains(shared, n) || strings.HasPrefix(n, adminParts) {
			continue
		}
		files := append(slices.Clone(shared), n)
		base := strings.TrimPrefix(n, "templates/")
		if base == "admin.html" {
			files = append(files, adminParts+"*.html")
		}
		s.pages[base] = template.Must(template.New(base).Funcs(funcs).Funcs(own).ParseFS(templateFS, files...))
	}
}

func (s *Server) Handler() http.Handler {
	s.init()
	// a page asked for without a session comes back after the login
	if s.Auth.LoginURL == nil {
		s.Auth.LoginURL = loginURL
	}
	if s.Auth.Fail == nil {
		s.Auth.Fail = s.fail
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
		root.Handle("/git/", longLived(s.Git)) // HTTP Basic auth, no cookies; a big clone takes time
	}
	if s.MCP != nil {
		root.Handle("/mcp", s.lintLived(s.MCP)) // Bearer tokens, no cookies; lint and transition run every rule
	}
	if s.MCPFile != nil {
		root.Handle(mcp.ExportFileRoute, s.MCPFile) // Bearer tokens, no cookies
		root.HandleFunc("/mcp/export/", func(w http.ResponseWriter, r *http.Request) {
			// not the login's redirect: a download would keep it as the report
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
		})
	}
	// Reject cross-origin state-changing requests (CSRF, incl. login CSRF).
	// The request log is outermost: it sees the status of every layer (a
	// refused origin, a body over the limit).
	return s.logRequests(gzipHandler(secureHeaders(s.HTTPS, http.NewCrossOriginProtection().Handler(limitBody(s.firstRun(routed(root)))))))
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

// applyConfig is a configuration the store took (Admin › Structure) on the
// pages and the style rules.
func (s *Server) applyConfig(c config.Config) {
	s.cfgMu.Lock()
	s.Cfg = c
	s.cfgMu.Unlock()
	if s.Rules != nil {
		s.Rules.SetConfig(c)
	}
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	p, err := s.base(r, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	if err = s.engList(p, r.URL.Query().Get("show")); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "engagements.html", p)
}
