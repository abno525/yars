package web

import (
	"bytes"
	"errors"
	"html/template"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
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

var funcs = template.FuncMap{"join": strings.Join, "checkedIn": checkedIn, "retestLabel": workflow.RetestLabel, "withdrawnAs": withdrawnAs, "fpath": findingURL,
	"static": staticPrefix, "score": scoreText, "cleared": cleared, "byline": bylineOf, "age": age,
	"actionTag": actionTag, "actionName": actionName, "statusLabel": workflow.StatusLabel, "statusTitle": workflow.StatusTitle, "shown": workflow.Shown, "dateRange": dateRange, "colspan": colspan,
	// a read panel refetches itself when the finding changed (MCP, another
	// tab); an open editor has no trigger, so it is never replaced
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
	},
	// what comment_tool is given: section is what the comment is on
	"comment": func(none, off bool, section string) any {
		return struct {
			None, Off bool
			Section   string
		}{none, off, section}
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

func (s *Server) fail(w http.ResponseWriter, err error) { s.failAs(w, err, "internal error") }

// failAs is fail with the words for a failure of the server itself.
func (s *Server) failAs(w http.ResponseWriter, err error, words string) {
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
	serverError(w, words)
}

// base builds the common page data; eng may be "" for pages outside an engagement.
func (s *Server) base(r *http.Request, eng string) (*page, error) {
	u := auth.UserFrom(r.Context())
	since := s.Events.StreamID(s.Events.Last()) // before anything the page shows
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
	p := &page{User: u, Engagements: engs, CanManage: canManage(s.Store.In(u, eng)), Director: canManage(u), CanEngs: canEngs(u), CanAdmin: canAdmin(u), Since: since, engsErr: err, inboxErr: err}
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
