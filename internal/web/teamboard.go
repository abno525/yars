package web

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/events"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// The team board (Team board tab): an engagement's notes ("leads") in a
// table, the selected note's thread beside it. Its URL keeps the view
// (?state=&q=&n=, ?new=1 for the New lead form), so a reload or an inbox
// link shows the same. Every change is a POST that answers with the whole
// board; open pages refresh on the "board" event (never a finding's).

// boardEvent is the event (and the Fid) of board changes.
const boardEvent = events.Board

// leadRows is how many rows the table shows at first and how many Load more
// adds; leadRowsMax the most it ever draws. leadTail is how many entries a
// thread shows at first; leadAll how many Show older draws at most (an entry
// is up to 10,000 characters of Markdown).
const (
	leadRows    = 200
	leadRowsMax = 2000
	leadTail    = 100
	leadAll     = 2000
)

// leadCaps are the table's page, its most and a thread's first entries, as
// this server has them (tests set smaller ones).
func (s *Server) leadCaps() (page, most, tail int) {
	page, most, tail = leadRows, leadRowsMax, leadTail
	if s.leadPage > 0 {
		page = s.leadPage
	}
	if s.leadMax > 0 {
		most = s.leadMax
	}
	if s.leadEntries > 0 {
		tail = s.leadEntries
	}
	return page, most, tail
}

var leadStateLabel = map[string]string{"open": "Open", "analyzing": "Analyzing", "confirmed": "Confirmed", "info": "Info", "dismissed": "Dismissed"}

// teamBoardView is the board: the filters, the table and the right column
// (a note's thread, the New lead form, or an empty panel).
type teamBoardView struct {
	URL        string // /e/<eng>/board
	RefreshURL string // the same view for live refreshes (with since=)
	SSEURL     string
	State, Q   string
	Filters    []link
	Rows       []leadRow
	More       int    // notes the table leaves out
	MoreURL    string // the same view with one page more ("" at the most it draws)
	MoreN      int    // how many rows that adds
	KeepRows   string // the view's row count ("" = the first page), sent along with every change
	ReadOnly   bool
	Sel        *leadView
	New        *newLeadView
	Edit       *editLeadView
}

// editLeadView is the form that changes a lead's title and host. Base is the
// title and host it was drawn from (store.NoteBase).
type editLeadView struct {
	ID, PostURL, CancelURL string
	Title, Host, Base      string
	Errs                   map[string]string
	KeepState, KeepQ       string
	KeepRows               string
	KeepAll                bool
}

type leadRow struct {
	ID, URL, State, StateLabel string
	Title, Host, By            string
	Activity                   template.HTML // the newest entry's time (boardClock)
	Replies                    int
	Finding, FindingURL        string
	Sel, Off                   bool
}

// leadView is the selected note's thread panel.
type leadView struct {
	ID, PostURL         string // PostURL: /e/<eng>/board/n/<ID>/
	Title, Host, By     string
	When                template.HTML
	State, StateLabel   string
	SevLabel            string
	Finding, FindingURL string
	CanMake, CanDismiss bool
	Writers             []string // who can write the finding, the viewer first; none when that is the viewer alone
	CanMove, ReadOnly   bool
	Moves               []option // Value = state, Label
	Severity            string
	Severities          []option
	Strip               *leadStrip // the finding it became, or why it was dismissed
	Items               []leadItem
	Older               int
	OlderURL            string // the same view with every entry ("" when it shows all it draws)
	EditURL             string // the view with the edit form ("" = read only)
	KeepRows            string
	KeepAll             bool
	NoReplies           bool
	Error               string // a refused change, on its own line under the action row
	Text, TextError     string // the composer after a refused post
	Quote               string // Quote request: the request block the composer gets
	KeepState, KeepQ    string // the board's filter, sent along with every change
}

// leadStrip is a one-line event row: Finding F-007, Dismissed · reason …
type leadStrip struct {
	What, Text, URL, User string
	Time                  template.HTML
}

// leadItem is one timeline entry: a message (HTML) or an event strip.
type leadItem struct {
	Msg      bool
	First    bool
	User     string
	Time     template.HTML
	HTML     template.HTML
	Severity string // a severity event: shown as a chip on its row
	Strip    *leadStrip
}

// newLeadView is the New lead form.
type newLeadView struct {
	Title, Host, State, Text string
	Errs                     map[string]string
}

func (s *Server) routesTeamBoard(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/board", s.withBoard(s.teamBoard))
	mux.HandleFunc("POST /e/{eng}/board", s.withBoard(s.teamBoardCreate))
	mux.HandleFunc("GET /e/{eng}/board/n/{note}", s.withBoard(s.teamBoardNote))
	mux.HandleFunc("POST /e/{eng}/board/n/{note}/{act}", s.withBoard(s.teamBoardAct))
}

// withBoard answers 404 without a database: there is no board (and no tab).
func (s *Server) withBoard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Store.DB() == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}
}

// sevLabel is a severity as the board writes it ("High").
func sevLabel(sev string) string {
	if sev == "" {
		return "Unset"
	}
	return strings.ToUpper(sev[:1]) + sev[1:]
}

// boardQuery is what a request asks of the board view: the filter, the
// search and the selected note ("" = the newest). Rows is how many leads the
// table draws (0 = the first page) and All whether the thread shows every
// entry: both are part of the view, so a reload, a live refresh and the
// answer to a change draw what the page showed. Edit asks for the selected
// note's edit form.
type boardQuery struct {
	State, Q, Note string
	New, Edit, All bool
	Rows           int
}

// boardQueryOf reads the view a request asks for (a POST carries the view it
// was sent from in its keep_ fields). A row count that is no number, not
// above the first page or above the most the table draws is the first page.
func (s *Server) boardQueryOf(r *http.Request) boardQuery {
	v := r.URL.Query()
	if r.Method == http.MethodPost {
		v = url.Values{"state": {r.FormValue("keep_state")}, "q": {r.FormValue("keep_q")}, "rows": {r.FormValue("keep_rows")}, "all": {r.FormValue("keep_all")}}
	}
	q := boardQuery{State: v.Get("state"), Q: strings.TrimSpace(v.Get("q")), Note: v.Get("n"), New: v.Get("new") == "1", Edit: v.Get("edit") == "1", All: v.Get("all") == "1"}
	if _, ok := leadStateLabel[q.State]; !ok {
		q.State = ""
	}
	if len([]rune(q.Q)) > 200 {
		q.Q = string([]rune(q.Q)[:200])
	}
	page, most, _ := s.leadCaps()
	if n, err := strconv.Atoi(v.Get("rows")); err == nil && n > page && n <= most {
		q.Rows = n
	}
	return q
}

// keepRows is the row count as a form's hidden field carries it.
func (q boardQuery) keepRows() string {
	if q.Rows == 0 {
		return ""
	}
	return strconv.Itoa(q.Rows)
}

// url is the board URL of a view of q with note n selected.
func (q boardQuery) url(eng, n string) string {
	if e := q.values(n).Encode(); e != "" {
		return "/e/" + eng + "/board?" + e
	}
	return "/e/" + eng + "/board"
}

// values are the parameters of url.
func (q boardQuery) values(n string) url.Values {
	v := url.Values{}
	setOrDel(v, "state", q.State)
	setOrDel(v, "q", q.Q)
	setOrDel(v, "n", n)
	setOrDel(v, "rows", q.keepRows())
	if q.All {
		v.Set("all", "1")
	}
	if q.Edit {
		v.Set("edit", "1")
	}
	return v
}

// boardPage is the board tab with q's view, note sel open (see teamBoardFor).
func (s *Server) boardPage(r *http.Request, eng string, q boardQuery, sel int) (*page, error) {
	since := s.Events.StreamID(s.Events.Last())
	// the board first: it marks the note it opens seen, then the tab counts
	tb, err := s.teamBoardFor(auth.UserFrom(r.Context()), eng, q, sel)
	if err != nil {
		return nil, err
	}
	p, err := s.tabPage(r, "board")
	if err != nil {
		return nil, err
	}
	p.TeamBoard, p.Since = tb, since // of before the board was read
	return p, nil
}

// teamBoardFor builds the board for q, selecting note sel (0 = the newest
// shown), as seen by u; it marks the selected note seen.
func (s *Server) teamBoardFor(u config.User, eng string, q boardQuery, sel int) (teamBoardView, error) {
	base := "/e/" + eng + "/board"
	v := teamBoardView{URL: base, State: q.State, Q: q.Q, ReadOnly: s.Store.Archived(eng),
		SSEURL: "/events?" + url.Values{"eng": {eng}, "f": {boardEvent}}.Encode()}
	// the stamp before the content: a write during the render leaves the
	// refresh URL behind, so the next refresh shows it
	stamp, err := s.Store.NoteStamp(eng, u)
	if err != nil {
		return v, err
	}
	counts, err := s.Store.NoteCounts(eng, u)
	if err != nil {
		return v, err
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	for _, st := range append([]string{""}, store.NoteStates...) {
		label, n := leadStateLabel[st], counts[st]
		if st == "" {
			label, n = "All", total
		}
		// another filter starts at the first page, with no lead open
		fq := boardQuery{State: st, Q: q.Q}
		v.Filters = append(v.Filters, link{Key: st, Label: label, Count: n, Active: st == q.State, URL: fq.url(eng, ""), Keys: filterKey(len(v.Filters))})
	}
	// the table draws the view's row count, never an offset: the order is by
	// activity, which moves while people post
	page, most, _ := s.leadCaps()
	limit := max(q.Rows, page)
	notes, err := s.Store.Notes(eng, store.NoteFilter{State: q.State, Q: q.Q, Limit: limit + 1}, u)
	if err != nil {
		return v, err
	}
	v.KeepRows = q.keepRows()
	if len(notes) > limit {
		notes, v.More = notes[:limit], 1
		if next := min(limit+page, most); next > limit {
			mq := boardQuery{State: q.State, Q: q.Q, Rows: next, All: q.All}
			note := ""
			if sel > 0 {
				note = store.NoteID(sel)
			}
			v.MoreURL, v.MoreN = mq.url(eng, note), next-limit
		}
	}
	if sel == 0 && !q.New && len(notes) > 0 {
		sel = notes[0].Num
	}
	// a row opens its lead in the same table; "every entry" is the open
	// thread's, not the next one's
	rowq := boardQuery{State: q.State, Q: q.Q, Rows: q.Rows}
	now := time.Now()
	for _, n := range notes {
		id := store.NoteID(n.Num)
		row := leadRow{ID: id, URL: rowq.url(eng, id), State: n.State, StateLabel: leadStateLabel[n.State], Title: n.Title, Host: n.Host, By: n.Author,
			Activity: boardClock(n.Activity, false, now), Replies: n.Replies, Sel: n.Num == sel && !q.New, Off: n.State == "dismissed"}
		if n.Finding != "" {
			row.Finding, row.FindingURL = n.Finding, findingURL(eng, n.Finding)
		}
		v.Rows = append(v.Rows, row)
	}
	if q.New {
		if !v.ReadOnly {
			v.New = &newLeadView{State: "open"}
		}
	} else if sel > 0 {
		n, err := s.Store.Note(eng, sel, u)
		if err != nil {
			return v, err
		}
		if err := s.Store.SeeNote(eng, sel, u); err != nil {
			return v, err
		}
		if v.Sel, err = s.leadViewOf(n, u, q, v.ReadOnly); err != nil {
			return v, err
		}
		if v.Sel.CanMake {
			if team := slices.DeleteFunc(usernames(s.team(eng)), func(n string) bool { return n == u.Username }); len(team) > 0 {
				v.Sel.Writers = append([]string{u.Username}, team...)
			}
		}
		// the edit form takes the thread's place, for a lead that can change
		if q.Edit && v.Sel.EditURL != "" {
			back := q
			back.Edit = false
			v.Edit = &editLeadView{ID: v.Sel.ID, PostURL: v.Sel.PostURL + "edit", CancelURL: back.url(eng, v.Sel.ID), Title: n.Title, Host: n.Host, Base: store.NoteBase(n),
				KeepState: q.State, KeepQ: q.Q, KeepRows: q.keepRows(), KeepAll: q.All}
		}
	}
	if s.boardRead != nil {
		s.boardRead()
	}
	// a refresh asks for what is drawn, which can be less than q asked for
	open, drawn := "", q
	drawn.All, drawn.Edit = q.All && v.Sel != nil, v.Edit != nil
	if v.Sel != nil {
		open = v.Sel.ID
	}
	rq := drawn.values(open)
	if q.New {
		rq.Set("new", "1")
	}
	rq.Set("since", strconv.FormatInt(stamp, 10))
	v.RefreshURL = base + "?" + rq.Encode()
	return v, nil
}

// leadViewOf is a note's thread panel for u.
func (s *Server) leadViewOf(n store.Note, u config.User, q boardQuery, archived bool) (*leadView, error) {
	eng, id := n.Eng, store.NoteID(n.Num)
	linked := n.Finding != "" || n.Pending
	ro := archived || linked
	now := time.Now()
	v := &leadView{ID: id, PostURL: "/e/" + eng + "/board/n/" + id + "/", Title: n.Title, Host: n.Host, By: n.Author,
		When: boardClock(n.Created, true, now), State: n.State, StateLabel: leadStateLabel[n.State], SevLabel: sevLabel(n.Severity), ReadOnly: ro, Severity: n.Severity,
		CanMake: !ro && (n.State == "confirmed" || n.State == "info"), CanDismiss: !ro && n.State != "dismissed", CanMove: !ro,
		KeepState: q.State, KeepQ: q.Q, KeepRows: q.keepRows(), KeepAll: q.All}
	if n.Finding != "" {
		v.Finding, v.FindingURL = n.Finding, findingURL(eng, n.Finding)
	}
	if !ro {
		eq := boardQuery{State: q.State, Q: q.Q, Rows: q.Rows, All: q.All, Edit: true}
		v.EditURL = eq.url(eng, id)
	}
	for _, st := range store.NoteStates {
		if st != "dismissed" {
			v.Moves = append(v.Moves, option{Value: st, Label: leadStateLabel[st]})
		}
	}
	for _, sev := range s.conf().Severities {
		v.Severities = append(v.Severities, option{Value: sev, Label: sevLabel(sev)})
	}
	host := n.Host
	if p, err := url.Parse(host); err == nil && p.Host != "" {
		host = p.Host
	}
	if host == "" {
		host = "example.test"
	}
	v.Quote = "```http\nGET / HTTP/1.1\nHost: " + host + "\n```\n"
	_, _, tail := s.leadCaps()
	if q.All {
		tail = max(tail, leadAll) // every entry, up to the most a page draws
	}
	msgs, older, err := s.Store.NoteMessages(eng, n.Num, tail, u)
	if err != nil {
		return nil, err
	}
	if v.Older = older; older > 0 && !q.All {
		aq := boardQuery{State: q.State, Q: q.Q, Rows: q.Rows, All: true}
		v.OlderURL = aq.url(eng, id)
	}
	// the finding it became, or why it is dismissed, heads the thread
	pinned := -1
	for i := len(msgs) - 1; i >= 0; i-- {
		m := msgs[i]
		if (m.Kind == db.KindFinding && n.Finding != "") || (m.Kind == db.KindDismiss && n.State == "dismissed") {
			pinned = i
			break
		}
	}
	replies := 0
	for i, m := range msgs {
		at := boardClock(m.TS, true, now)
		switch m.Kind {
		case db.KindMsg:
			v.Items = append(v.Items, leadItem{Msg: true, First: i == 0, User: m.User, Time: at, HTML: s.renderMD(m.Text)})
			if i > 0 {
				replies++
			}
			continue
		case db.KindSeverity:
			v.Items = append(v.Items, leadItem{User: m.User, Time: at, Severity: "Severity · " + sevLabel(m.Text)})
			replies++
			continue
		}
		st := &leadStrip{User: m.User, Time: at}
		switch m.Kind {
		case db.KindState:
			st.What, st.Text = "State", leadStateLabel[m.Text]
		case db.KindDismiss:
			st.What, st.Text = "Dismissed", m.Text
		case db.KindDup:
			st.What, st.Text = "Duplicate of", m.Text
			if m.Text == "" {
				st.Text = "cleared"
			} else {
				st.URL = dupURL(eng, m.Text)
			}
		case db.KindFinding:
			st.What, st.Text = "Finding", m.Text
			if i == pinned { // else it was deleted
				st.URL = findingURL(eng, m.Text)
			}
		case db.KindGone:
			st.What, st.Text = "Finding deleted", m.Text
		case db.KindEdit:
			st.What, st.Text = "Edited", m.Text
		default:
			continue
		}
		if i == pinned {
			v.Strip = st
			continue
		}
		v.Items = append(v.Items, leadItem{Strip: st})
		replies++
	}
	v.NoReplies = replies == 0 && older == 0
	return v, nil
}

// dupURL links a duplicate-of value of eng: a note on the board or a
// finding (both of the same engagement, checked when it was set).
func dupURL(eng, ref string) string {
	if strings.HasPrefix(ref, "F-") {
		return findingURL(eng, ref)
	}
	return boardQuery{}.url(eng, ref)
}

// renderBoard answers with the board: the whole page, or the board alone
// for htmx.
func (s *Server) renderBoard(w http.ResponseWriter, r *http.Request, status int, p *page) {
	if r.Header.Get("HX-Request") == "true" {
		s.execStatus(w, status, "team_board.html", "team_board", p.TeamBoard)
		return
	}
	s.renderStatus(w, status, "team_board.html", p)
}

func (s *Server) teamBoard(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	q := s.boardQueryOf(r)
	sel := 0
	if q.Note != "" {
		n, ok := store.ParseNoteID(q.Note)
		if !ok {
			http.NotFound(w, r)
			return
		}
		sel = n
	}
	// a live refresh of an unchanged board: nothing to send
	if since := r.URL.Query().Get("since"); since != "" && r.Header.Get("HX-Request") == "true" {
		if st, err := s.Store.NoteStamp(eng, auth.UserFrom(r.Context())); err == nil && strconv.FormatInt(st, 10) == since {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	p, err := s.boardPage(r, eng, q, sel)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.renderBoard(w, r, http.StatusOK, p)
}

// teamBoardNote is /e/<eng>/board/n/<ID>: the board with that note open.
func (s *Server) teamBoardNote(w http.ResponseWriter, r *http.Request) {
	n, ok := store.ParseNoteID(r.PathValue("note"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	eng := r.PathValue("eng")
	if _, err := s.Store.Note(eng, n, auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, boardQuery{}.url(eng, store.NoteID(n)), http.StatusSeeOther)
}

// fieldLabels name form fields in errors shown away from the field.
var fieldLabels = map[string]string{"reason": "Reason", "severity": "Severity", "state": "State", "text": "Reply"}

// boardChanged tells open board pages that eng's board changed (IDs only).
// The store's change brings it (publishChange), so a press and an MCP call
// are told alike.
func (s *Server) boardChanged(eng string) {
	s.Events.Publish(events.Event{Eng: eng, Fid: boardEvent, Kind: boardEvent})
	// the board's own event reaches the board page only: the inbox (New on
	// team board) and the badge hear of it this way
	s.inboxChanged(eng)
}

// inboxChanged tells the open pages that the inbox of eng's team may hold
// something new (events.Notice: the engagement's ID and nothing else).
func (s *Server) inboxChanged(eng string) {
	if eng != "" {
		s.Events.Publish(events.Event{Eng: eng, Kind: events.Notice})
	}
}

func (s *Server) teamBoardCreate(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	if s.Store.Archived(eng) {
		s.fail(w, store.ErrArchived)
		return
	}
	u := auth.UserFrom(r.Context())
	f := newLeadView{Title: r.FormValue("title"), Host: r.FormValue("host"), State: r.FormValue("state"), Text: r.FormValue("text")}
	n, err := s.Store.CreateNote(eng, f.Title, f.Host, f.State, f.Text, u)
	var fe *store.FieldError
	if errors.As(err, &fe) {
		q := s.boardQueryOf(r)
		q.New = true
		p, err := s.boardPage(r, eng, q, 0)
		if err != nil {
			s.fail(w, err)
			return
		}
		f.Errs = map[string]string{fe.Field: fe.Msg}
		p.TeamBoard.New = &f
		s.renderBoard(w, r, http.StatusBadRequest, p)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.boardAfter(w, r, http.StatusOK, eng, n.Num, s.boardUnheard(eng, f.Text, u))
}

// boardUnheard is what a lead's panel says after a message whose @names did
// not all get a notice (nil when they did): the message is posted, the line
// stands where a refused change is said.
func (s *Server) boardUnheard(eng, text string, u config.User) func(*leadView) {
	line := store.UnheardLine(s.Store.Unheard(eng, text, u))
	if line == "" {
		return nil
	}
	return func(v *leadView) { v.Error = line }
}

// boardAfter answers a change with the board showing note num; refused,
// when set, is what the note's panel says went wrong.
func (s *Server) boardAfter(w http.ResponseWriter, r *http.Request, status int, eng string, num int, refused func(*leadView)) {
	q := s.boardQueryOf(r)
	p, err := s.boardPage(r, eng, q, num)
	if err != nil {
		s.fail(w, err)
		return
	}
	if refused != nil && p.TeamBoard.Sel != nil {
		refused(p.TeamBoard.Sel)
	}
	if r.Header.Get("HX-Request") == "true" {
		// the view the change was sent from, with its rows and its entries
		w.Header().Set("HX-Push-Url", boardQuery{State: q.State, Q: q.Q, Rows: q.Rows, All: q.All}.url(eng, store.NoteID(num)))
	}
	s.renderBoard(w, r, status, p)
}

// boardEditRefused answers a refused edit of note num with the board and
// the form again: the typed title and host, the field's message, and the
// base the form was sent with.
func (s *Server) boardEditRefused(w http.ResponseWriter, r *http.Request, eng string, num int, fe *store.FieldError) {
	q := s.boardQueryOf(r)
	q.Edit = true
	p, err := s.boardPage(r, eng, q, num)
	if err != nil {
		s.fail(w, err)
		return
	}
	if f := p.TeamBoard.Edit; f != nil {
		f.Title, f.Host, f.Base = r.FormValue("title"), r.FormValue("host"), r.FormValue("base")
		f.Errs = map[string]string{fe.Field: fe.Msg}
	}
	s.renderBoard(w, r, http.StatusBadRequest, p)
}

func (s *Server) teamBoardAct(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	num, ok := store.ParseNoteID(r.PathValue("note"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	u := auth.UserFrom(r.Context())
	if _, err := s.Store.Note(eng, num, u); err != nil {
		s.fail(w, err)
		return
	}
	if s.Store.Archived(eng) {
		s.fail(w, store.ErrArchived)
		return
	}
	var err error
	switch r.PathValue("act") {
	case "post":
		err = s.Store.PostNote(eng, num, r.FormValue("text"), u)
	case "state":
		err = s.Store.SetNoteState(eng, num, r.FormValue("from"), r.FormValue("to"), u)
	case "dismiss":
		err = s.Store.DismissNote(eng, num, r.FormValue("from"), r.FormValue("reason"), u)
	case "severity":
		err = s.Store.SetNoteSeverity(eng, num, r.FormValue("severity"), u)
	case "finding":
		_, err = s.Store.MakeFindingFor(eng, num, r.FormValue("writer"), u)
	case "edit":
		err = s.Store.EditNote(eng, num, r.FormValue("base"), r.FormValue("title"), r.FormValue("host"), u)
	default:
		http.NotFound(w, r)
		return
	}
	var fe *store.FieldError
	var denied *workflow.Denied
	if r.PathValue("act") == "edit" && errors.As(err, &fe) {
		s.boardEditRefused(w, r, eng, num, fe) // the form again, with what was typed
		return
	}
	// a reply or a reason was typed: a board in its place would take the text
	// along (htmx swaps a 409), so the answer is the message alone
	if what := map[string]string{"post": "not posted: ", "dismiss": "not dismissed: "}[r.PathValue("act")]; what != "" {
		switch {
		case errors.Is(err, store.ErrBoardStale):
			http.Error(w, what+store.NoteID(num)+" was changed meanwhile", http.StatusUnprocessableEntity)
			return
		case errors.Is(err, store.ErrBoardLocked):
			http.Error(w, what+store.NoteID(num)+" is a finding now", http.StatusUnprocessableEntity)
			return
		}
	}
	switch {
	case err == nil:
		var said func(*leadView)
		if r.PathValue("act") == "post" {
			said = s.boardUnheard(eng, r.FormValue("text"), u)
		}
		s.boardAfter(w, r, http.StatusOK, eng, num, said)
	case errors.As(err, &fe):
		s.boardAfter(w, r, http.StatusBadRequest, eng, num, func(v *leadView) {
			if fe.Field == "text" {
				v.Text, v.TextError = r.FormValue("text"), fe.Msg
				return
			}
			msg := fe.Msg
			if msg == "Required" {
				msg = fieldLabels[fe.Field] + ": required"
			}
			v.Error = msg
		})
	case errors.Is(err, store.ErrBoardStale):
		s.boardAfter(w, r, http.StatusConflict, eng, num, func(v *leadView) { v.Error = "Changed meanwhile" })
	case errors.Is(err, store.ErrBoardLocked):
		s.boardAfter(w, r, http.StatusConflict, eng, num, func(v *leadView) { v.Error = "Read only: a finding now" })
	case errors.Is(err, store.ErrInvalidBody):
		s.boardAfter(w, r, http.StatusBadRequest, eng, num, func(v *leadView) { v.Error = "The first message can't be a description" })
	case errors.Is(err, store.ErrInvalidValue):
		s.boardAfter(w, r, http.StatusBadRequest, eng, num, func(v *leadView) {
			v.Error = store.Refusal(err)
		})
	case r.PathValue("act") == "finding" && errors.As(err, &denied):
		s.boardAfter(w, r, http.StatusBadRequest, eng, num, func(v *leadView) { v.Error = denied.Reason })
	default:
		s.fail(w, err)
	}
}
