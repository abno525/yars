package web

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// histEvent is one row of a finding's history: a commit that changed its
// file, or a workflow event from the chat.
type histEvent struct {
	Key, Kind     string // Kind: content | status
	Class         string // the marker colour
	Who, Act      string // "alice", "edited Impact"
	AI            bool   // the AI made the commit for Who (Fix with AI)
	Token         int64  // the API token it was made through (0: none)
	Text, Short   string // a reason; the short commit hash
	Time          template.HTML
	URL           string
	On            bool
	Since         bool // not one event: everything since the viewer's sign-off
	NoBase        bool // no texts to compare: Since, and no version in the history has the signed content; or a version that was not read (history.MaxLoad)
	at            time.Time
	before, after []byte // file versions (content)
}

// histDiff is one changed part of a file between two versions.
type histDiff struct {
	Name, Section  string // Section: "" for the front matter, the whole file and a deletion (no button)
	Added, Removed int
	Lines          []histLine
	Base           string // the hash of the section's body in the finding now
	Button         bool   // this part has the button (diffParts.Can)
	Edited         bool   // the finding's text is another one than the older version's (diffParts.Marks)
}

// diffParts is a list of changed parts with one button each (the partial
// diff_parts): Verb asks first and posts Key, the section and its base to
// URL.
type diffParts struct {
	Diffs       []histDiff
	URL, Verb   string // "Restore", "Use"
	Key, KeyVal string // the hidden field: "ev" or "commit", and its value
	Can, Marks  bool   // Marks: a slot for the Edited tag before the button
}

// partsOf lists what differs from before to after as the pages draw it, with
// the lines of the whole text after for full. A part that is no section (the
// front matter, the whole file) has no Section.
func partsOf(before, after []byte, full bool) (ds []histDiff, added, removed int) {
	for _, c := range history.Changes(before, after) {
		lines := c.Lines
		if full {
			lines = nil
			for i, l := range strings.Split(c.After, "\n") {
				if c.After != "" {
					lines = append(lines, history.Line{Op: ' ', New: i + 1, Text: l})
				}
			}
		}
		d := histDiff{Name: c.Name, Added: c.Added, Removed: c.Removed, Lines: histLines(lines)}
		if c.Name != history.FrontMatter && c.Name != history.WholeFile && after != nil {
			d.Section = c.Name
		}
		added += c.Added
		removed += c.Removed
		ds = append(ds, d)
	}
	return ds, added, removed
}

// histLine is one shown line: Class "" (kept), "del" or "add".
type histLine struct {
	Class, Op, Text string
	No              int
}

func histLines(ls []history.Line) []histLine {
	out := make([]histLine, 0, len(ls))
	for _, l := range ls {
		h := histLine{Text: l.Text, No: l.New}
		switch l.Op {
		case '-':
			h.Class, h.Op, h.No = "del", "−", l.Old
		case '+':
			h.Class, h.Op = "add", "+"
		}
		out = append(out, h)
	}
	return out
}

type historyView struct {
	Back, URL       string
	Filters         []link
	Events          []histEvent
	Sel             *histEvent
	Full            bool
	DiffURL         string
	FullURL         string
	SinceURL        string // the diff since the viewer's own sign-off ("" = none to show)
	Parts           diffParts
	Error           string
	Added, Removed  int
	Content, Status int // counts for the filters
}

func (s *Server) routesHistory(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/f/{fid}/history", s.historyPage)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/history/restore", s.historyRestore)
}

// eventLabels says what a workflow event did, in the past tense.
var eventLabels = map[string]string{
	"submit": "submitted", "return": "returned", "clear": "signed off", "approve": "approved", "reopen": "reverted to verification",
	"report": "marked reported", "unreport": "reverted to complete", "withdraw": "withdrew", "revise": "revised", "take_back": "took back", "retest": "set the result", store.EventMerge: "merged in",
	"complete": "completed", store.EventMove: "moved here",
}

// eventLabelFor is the history's past tense of a workflow event, as the
// workflow (simple or not) names it: the simple workflow's revert goes back
// to draft. An unknown event is its own name.
func eventLabelFor(ev string, simple bool) string {
	if simple && ev == "reopen" {
		return "reverted to draft"
	}
	if l, ok := eventLabels[ev]; ok {
		return l
	}
	return ev
}

// versions reads the finding's file history (git, cached per engagement
// HEAD: the only page that starts git).
func (s *Server) versions(ref store.FindingRef) ([]history.Version, error) {
	repo, err := s.Store.EngRepo(ref.EngID)
	if err != nil {
		return nil, err
	}
	head, err := s.Store.EngHead(ref.EngID)
	if err != nil {
		return nil, err
	}
	return s.history.Versions(repo, ref.EngID+"/"+ref.Dir, head, path.Join("findings", ref.Dir, "finding.md"))
}

// canRestore: the authors, directors and leads there put an old text back,
// while the finding may be edited.
func (s *Server) canRestore(u config.User, ref store.FindingRef) bool {
	u = s.Store.In(u, ref.EngID)
	return (ref.F.Meta.IsAuthor(u.Username) || canManage(u)) && workflow.CanEdit(u, ref.F.Meta) && !s.Store.Archived(ref.EngID)
}

// historyOf builds the event list (filtered by show) and the selected
// event's changes.
func (s *Server) historyOf(r *http.Request, ref store.FindingRef) (historyView, error) {
	u := auth.UserFrom(r.Context())
	q := r.URL.Query()
	show := q.Get("show")
	if show != "content" && show != "status" {
		show = ""
	}
	base := findingURL(ref.EngID, ref.Dir)
	v := historyView{Back: base, URL: base + "/history", Full: q.Get("view") == "full",
		Parts: diffParts{URL: base + "/history/restore", Verb: "Restore", Key: "ev", Can: s.canRestore(u, ref)}}
	vs, err := s.versions(ref)
	if err != nil {
		return v, err
	}
	msgs, err := s.Store.ChatOf(ref, u)
	if err != nil {
		return v, err
	}
	var all []histEvent
	for i, ver := range vs {
		var before, after []byte
		if !ver.Unread {
			before, after = ver.Parent, ver.Raw
		}
		act := "created"
		if i+1 < len(vs) {
			if names := strings.Join(history.Changed(vs, i), ", "); names != "" {
				act = "edited " + names
			} else {
				act = ver.Subject
			}
		}
		cls := "ev-edit"
		if act == "created" {
			cls = "ev-create"
		}
		who, ai := history.Who(ver.Author)
		all = append(all, histEvent{Key: ver.Hash, Kind: "content", Class: cls, Who: who, AI: ai, Token: ver.Token, Act: act, Short: ver.Hash[:7],
			NoBase: ver.Unread, at: ver.Time, before: before, after: after})
	}
	simple := s.flow().Simple
	for _, m := range msgs {
		if m.Event == "" {
			continue
		}
		all = append(all, histEvent{Key: "m-" + m.ID, Kind: "status", Class: "ev-" + m.Event, Who: m.User, Token: m.Token, Act: eventLabelFor(m.Event, simple),
			Text: m.Text, at: m.TS})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].at.After(all[j].at) })
	// what this account signed off, when the text is another one now: the
	// account is the session's, and no value of the request picks the base
	signed := ""
	if s.flow().HasReviewers() {
		if signed, err = s.Store.SignedOff(ref.EngID, ref.F.Meta.ID, u.Username); err != nil {
			return v, err
		}
		if store.SameContent(signed, ref.Full) {
			signed = ""
		}
	}
	if signed != "" {
		v.SinceURL = v.URL + "?since=signoff"
	}
	since := signed != "" && q.Get("since") == "signoff"
	sel := q.Get("ev")
	if since {
		sel = "" // the view is of no one event
	} else if sel == "" {
		for _, e := range all {
			if e.Kind == "content" {
				sel = e.Key
				break
			}
		}
	}
	for _, e := range all {
		if e.Kind == "content" {
			v.Content++
		} else {
			v.Status++
		}
	}
	for _, e := range all {
		e.Time = timeEl(e.at, shapeFull)
		uv := url.Values{"ev": {e.Key}}
		if show != "" {
			uv.Set("show", show)
		}
		e.URL = v.URL + "?" + uv.Encode()
		e.On = e.Key == sel
		if e.On {
			cp := e
			v.Sel = &cp
		}
		if show == "" || e.Kind == show {
			v.Events = append(v.Events, e)
		}
	}
	for _, f := range []struct{ key, label string }{{"", "All"}, {"content", "Content"}, {"status", "Status"}} {
		uv := url.Values{}
		if f.key != "" {
			uv.Set("show", f.key)
		}
		if sel != "" {
			uv.Set("ev", sel)
		}
		u := v.URL
		if len(uv) > 0 {
			u += "?" + uv.Encode()
		}
		n := len(all)
		switch f.key {
		case "content":
			n = v.Content
		case "status":
			n = v.Status
		}
		v.Filters = append(v.Filters, link{Label: f.label, URL: u, Active: f.key == show, Count: n, Keys: filterKey(len(v.Filters))})
	}
	if since {
		// the signed version against the file now. The base is found by
		// its content, never by a commit's time: a commit made by hand has the
		// dates its author chose. No version with that content: an empty diff,
		// and the count slot shows a dash, not "−0 +0".
		v.Sel = &histEvent{Kind: "content", Who: u.Username, Since: true, NoBase: true}
		v.Parts.Can = false // Restore puts back one commit's text
		if b := store.SignedText(vs, signed); b != nil {
			v.Sel.before, v.Sel.after, v.Sel.NoBase = b, s.Store.HeadText(ref, vs[0].Raw), false
		}
	}
	if v.Sel != nil && v.Sel.Kind == "content" {
		mk := func(view string) string {
			if since {
				if view != "" {
					return v.SinceURL + "&view=" + view
				}
				return v.SinceURL
			}
			uv := url.Values{"ev": {v.Sel.Key}}
			if show != "" {
				uv.Set("show", show)
			}
			if view != "" {
				uv.Set("view", view)
			}
			return v.URL + "?" + uv.Encode()
		}
		v.DiffURL, v.FullURL = mk(""), mk("full")
		v.Parts.KeyVal = v.Sel.Key
		v.Parts.Diffs, v.Added, v.Removed = partsOf(v.Sel.before, v.Sel.after, v.Full)
		for i := range v.Parts.Diffs {
			if d := &v.Parts.Diffs[i]; d.Section != "" {
				cur, _ := ref.F.Section(d.Section)
				d.Base, d.Button = store.BodyHash(cur), true
			}
		}
	}
	return v, nil
}

func (s *Server) renderHistory(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Finding, err = s.Store.Finding(p.Eng.ID, r.PathValue("fid")); err != nil {
		s.fail(w, err)
		return
	}
	if p.History, err = s.historyOf(r, p.Finding); err != nil {
		s.fail(w, err)
		return
	}
	p.History.Error = errMsg
	p.TabTitle = p.Finding.F.Meta.ID + " history"
	s.renderStatus(w, status, "history.html", p)
}

func (s *Server) historyPage(w http.ResponseWriter, r *http.Request) {
	s.renderHistory(w, r, http.StatusOK, "")
}

// historyRestore puts a section back as the chosen commit left it: a
// normal section edit, refused when the section changed since the page
// showed it (base).
func (s *Server) historyRestore(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if !s.canRestore(u, ref) {
		s.fail(w, &workflow.Denied{Reason: "only the author, a director or a lead can restore while the finding may be edited"})
		return
	}
	ev, section := r.FormValue("ev"), r.FormValue("section")
	vs, err := s.versions(ref)
	if err != nil {
		s.fail(w, err)
		return
	}
	i := slices.IndexFunc(vs, func(v history.Version) bool { return v.Hash == ev })
	if i < 0 || vs[i].Raw == nil {
		http.NotFound(w, r)
		return
	}
	old, err := finding.Parse(vs[i].Raw)
	if err != nil || old.Unclear()[section] {
		http.Error(w, "that version can't be read", http.StatusBadRequest)
		return
	}
	body, had := old.Section(section)
	if !had && !slices.Contains(s.sectionNames(ref.F), section) {
		http.NotFound(w, r) // as every other address of a section
		return
	}
	err = s.Store.UpdateSection(ref.EngID, ref.Dir, section, body, r.FormValue("base"), u)
	if errors.Is(err, store.ErrConflict) {
		r.URL.RawQuery = url.Values{"ev": {ev}}.Encode()
		s.renderHistory(w, r, http.StatusConflict, section+" changed since; reload")
		return
	}
	if errors.Is(err, store.ErrInvalidBody) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, findingURL(ref.EngID, ref.Dir)+"/history", http.StatusSeeOther)
}
