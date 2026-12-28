package web

import (
	"net/url"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
)

// page is what a template is given: the frame that every page has, and the parts
// that some pages fill. The parts are embedded, so a template names their
// fields as the page's own.
type page struct {
	User        config.User
	Engagements []store.Engagement
	Eng         store.Engagement
	CanManage   bool        // a director's rights on this page: the account's, or its role in Eng
	Director    bool        // the account is a director's, whatever its role in Eng
	CanEngs     bool        // creates engagements and changes the teams they see (directors and admins)
	CanAdmin    bool        // the Admin nav item
	Nav         string      // active top-bar item: "" (findings), "inbox" (the inbox and the notifications page), "templates" (the templates, a template and its history), "search", "admin" or "settings" (the user name: Settings and Developers)
	Bare        bool        // no top bar: login and first run
	Archive     archiveView // the engagement is archived: read-only bar
	Inbox       inboxView   // the badge of the top bar, and the inbox page
	TabTitle    string      // the browser tab's title before " · YARS" ("" = the engagement's name)
	LastEng     string      // a page outside an engagement: the engagement opened last in this browser ("" = none)
	Since       string      // the last event before the page was read: its event stream begins there
	engsErr     error       // the index did not give Engagements: a page that lists them fails with it
	inboxErr    error       // Inbox could not be read: a page made of it fails with it

	// several pages
	Error     string
	Form      url.Values
	FieldErrs map[string]string // a form's errors by field name
	Rows      []index.Row
	Finders   []string // who can be chosen in the findings list, and on the New finding form
	Users     []config.User
	CloneURL  string
	Tpl       tplView // templates, the template picker

	loginPart
	homePart
	engPart
	listPart
	findingPart
	inboxPart
	retestPart

	// pages with one view of their own
	Admin     adminView
	Settings  settingsView
	ExportV   exportView
	History   historyView // a finding's history
	FromTpl   fromTplView // a finding's template: what changed since
	Merge     mergeView   // the Merge confirm page
	Move      moveView    // the Move confirm page
	Purge     purgeView   // the Purge confirm page, from history or the server
	Delete    deleteView  // the page that deletes an engagement
	Docs      docsView    // the developer docs
	Search    searchView  // the Search page
	TeamBoard teamBoardView
	ErrPage   errPageView // an error answered as a page (errorPages)
}

// loginPart is the login page's.
type loginPart struct {
	Next string // the page to go on to (safeNext; "" = the start page)
	// the lockout: the time left as m:ss ("" = none) and in seconds (the
	// countdown runs from these, not the browser's clock)
	LockLeft string
	LockSecs int
}

// homePart is the list of engagements.
type homePart struct {
	EngRows     []engRow
	DeletedRows []deletedRow // the deleted engagements (directors and admins)
	EngShow     string       // the filter: "", "active", "archived" or "deleted"
}

// engPart is what the tabs of an engagement have.
type engPart struct {
	ETab        engTabs // the tabs themselves (Findings, Overview, Report, Coverage, Settings)
	IsRetest    bool
	Source      store.Engagement // the engagement it is a retest of
	Overview    overviewView
	Report      reportView
	Coverage    coverageTab
	EngSettings engSettingsView
}

// listPart is the findings list of an engagement.
type listPart struct {
	Offset        int    // first row shown (pages after the first)
	MoreN         int    // how many rows Load more adds
	MoreURL       string // the next page ("" = no more)
	ListURL       string // the list as filtered and sorted now (live refresh)
	LiveURL       string // its event stream ("" = no live refresh)
	Q             string // the search
	SearchURL     string // the list as filtered and sorted now, without q (the box supplies it)
	Finder        string // only what this person found
	FinderURL     string // the list without that filter (the select supplies it)
	StatusFilters []link
	Columns       []link
	Bulk          bulkBar                  // bulk state change
	Bars          boardBars                // progress and severity bars
	BarsOOB       bool                     // the bars are sent out of band (after a bulk run)
	Outcomes      map[string]index.Outcome // how the retest of a finding ended, by its ID
	RetestCol     bool                     // there is a Retest column for them
}

// findingPart is the page of a finding; some of its panels are a template's too.
type findingPart struct {
	Finding    store.FindingRef
	Unreadable string   // a finding file that does not parse: its path in the engagement
	Head       headView // title, status and severity
	Panels     []panel
	CVSS       cvssView
	Details    detailsView
	Assets     assetsView // affected assets
	Refs       refsView   // CWE, OWASP and CVE IDs
	Attach     *attachView
	WF         wfView
	Chat       chatView
	Checks     checksView
	Retest     *retestView
	Dups       dupView // possible duplicates
	CanMerge   bool    // Merge into
	CanMove    bool    // Move to
}

// inboxPart is the inbox and the notifications page.
type inboxPart struct {
	InboxLists inboxLists // one page of each list
	InboxLive  inboxLive  // … drawn, in the element that refreshes itself
	Notes      notesView
	Unread     int // unread notifications
}

// retestPart is the New retest form.
type retestPart struct {
	Copy     []copyBox             // what else it takes from the engagement
	Trackers map[string]*trackView // a finding's Jira issue, by its ID
}
