package web

import (
	"bytes"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/render"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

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
	},
	"foot": func(msg, url, target string) footArgs { return footArgs{Error: msg, URL: url, Target: target} },
	// what edit_tool is given: url is the editor, target what it replaces
	"tool": func(locked, off bool, url, target string) any {
		return struct {
			Locked, Off bool
			URL, Target string
		}{locked, off, url, target}
	}}

// footArgs is what editor_foot is given: the editor's message, the address its
// Cancel asks for and the part of the page that answer replaces.
type footArgs struct {
	Error, URL, Target string
	NoDraft            bool // the editor keeps none: no Restore
}

// filledRows is how many of rows (a slice) hold something: an editor's empty
// row is not counted, be it a struct or a list of empty texts.
func filledRows(rows any) int {
	n := 0
	for v, i := reflect.ValueOf(rows), 0; v.IsValid() && i < v.Len(); i++ {
		row := v.Index(i)
		if cells, ok := row.Interface().([]string); ok {
			if strings.Join(cells, "") != "" {
				n++
			}
		} else if !row.IsZero() {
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

func (s *Server) render(w http.ResponseWriter, name string, p *page) {
	s.renderStatus(w, http.StatusOK, name, p)
}

func (s *Server) renderStatus(w http.ResponseWriter, status int, name string, p *page) {
	s.keepEng(w, p, status)
	s.execStatus(w, status, name, "layout", p)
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
