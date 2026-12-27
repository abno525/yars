package web

import (
	"cmp"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// destCard is one button of the export page: a download or a destination.
type destCard struct {
	ID, Name, Sub string
	Disabled      bool
}

// pickRow is a finding in the export picker.
type pickRow struct {
	Dir, ID, Title, Status, Author, Keys string
	Shown                                string // the state the UI shows (workflow.Shown)
	On, Off                              bool   // ticked; not exportable (not complete or reported)
	Unreadable                           bool   // its file cannot be read: Title is its folder
	OwnKey                               bool   // the author has a personal key
	OOB                                  bool   // its state, beside the last poll of a job
}

// wdRow is a withdrawn finding in the picker: a ticked one is listed at the end
// of the report. Type is as shown, DuplicateOf an ID; "" for none.
type wdRow struct {
	Dir, ID, Title, Type, DuplicateOf string
	On                                bool
}

// historyRow is a line of the History table. Download is the file it made,
// while the viewer, who made it, can still fetch it.
type historyRow struct {
	When                                                    template.HTML
	By, Dest, SentAs, State, URL, Error, RetryURL, Download string
	N                                                       int
}

// historyPanel is the History panel; OOB: it comes beside the last poll of a
// job.
type historyPanel struct {
	Rows []historyRow
	OOB  bool
}

// tocLink is a finding in the list beside the preview: No is its number in
// the report.
type tocLink struct {
	No                int
	Anchor, ID, Title string
}

type exportView struct {
	Enabled    bool // exporting is set up on this server
	CanSend    bool // destinations take sends (not archived)
	CanSetup   bool // a director: the Brands and Destinations editors
	CanIssue   bool // a report can be issued (by a director)
	Dests      []destCard
	Downloads  []destCard
	Data       []destCard // the downloads another program reads
	LoadErrors []string
	Picks      []pickRow
	Pickable   int
	Ticked     int // of those, ticked (the head's "N of M"; app.js keeps it current)
	Withdrawn  []wdRow
	WdTicked   int // of those, ticked
	Result     *sendResult
	History    historyPanel
	Report     template.HTML          // preview: the report
	Chapters   []export.Chapter       // preview: the chapters, in the report's language
	Toc        []tocLink              // preview: the findings
	Appendices []export.AppendixTitle // preview: what follows them
	Picked     ticks                  // preview, the Issue page: what the report is of
	Setup      destSetup              // the destinations editor
	Brands     brandSetup             // the brands editor
	Issue      issueForm              // the Issue page
	Issued     issuedView             // the issued versions
	Job        jobView                // the viewer's report made in the background
	exporters  []export.Exporter
}

// builtin is a built-in file; a pandoc one needs pandoc on the server, a data
// one (export.DataFormats) exports set up there.
type builtin struct {
	ID, Name, Sub string
	Pandoc, Data  bool
}

// destSub is a destination's second line: where it goes, and whether it
// marks what it gets reported.
func destSub(ex export.Exporter) string {
	var parts []string
	switch ex.Type {
	case "jira":
		parts = append(parts, ex.Host(), ex.Jira.Project)
	case "confluence":
		if ex.Service() {
			parts = append(parts, ex.Host(), ex.Confluence.Space)
		} else {
			parts = append(parts, "confluence", "html")
		}
	case "pandoc":
		parts = append(parts, "pandoc", ex.Format)
	case "script":
		parts = append(parts, "script", ex.Extension)
	case "data":
		parts = append(parts, "data", ex.Format)
	}
	if ex.Marks() {
		parts = append(parts, "marks reported")
	}
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), " · ")
}

// exporters loads the destinations (nil when exporting is off).
func (s *Server) exporters() ([]export.Exporter, []string) {
	if s.Export == nil {
		return nil, nil
	}
	es, errs := export.Load(s.Export.Dir)
	var msgs []string
	for _, e := range errs {
		msgs = append(msgs, e.Error())
	}
	return es, msgs
}

func findExporter(es []export.Exporter, id string) (export.Exporter, bool) {
	i := slices.IndexFunc(es, func(e export.Exporter) bool { return e.ID == id })
	if i < 0 {
		return export.Exporter{}, false
	}
	return es[i], true
}

// destName is how the history names a destination or download.
func destName(es []export.Exporter, id string) string {
	if dl, ok := strings.CutPrefix(id, "download:"); ok {
		for _, d := range downloads {
			if d.ID == dl {
				return d.Name
			}
		}
		return dl
	}
	if ex, ok := findExporter(es, id); ok {
		return ex.Name
	}
	return id
}

// withUnlisted is rows, every finding of eng in the table of findings that is not
// in gone (the withdrawn ones), by severity, with those the table lacks though
// their file is there. One that cannot be read has no status, its folder as the
// title and no severity, so it stands after those with one. One that can be was
// mended by hand since the table was made.
func (s *Server) withUnlisted(eng string, rows, gone []index.Row) ([]index.Row, error) {
	dirs, err := s.Store.FindingDirs(eng)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	for _, row := range slices.Concat(rows, gone) {
		listed[row.Dir] = true
	}
	n := len(rows)
	for _, dir := range dirs {
		if listed[dir] {
			continue
		}
		ref, err := s.Store.Finding(eng, dir)
		if errors.Is(err, store.ErrNotFound) { // it went meanwhile
			continue
		}
		row := index.Row{EngID: eng, Dir: dir, ID: store.LogID(dir), Title: dir}
		if err == nil {
			m := ref.F.Meta
			row.ID, row.Title, row.Status, row.Shown = m.ID, m.Title, m.Status, workflow.Shown(m)
			row.Severity, row.Author = store.SeverityOf(m), m.Author
		}
		rows = append(rows, row)
	}
	if len(rows) == n {
		return rows, nil
	}
	sevs := s.conf().Severities
	rank := func(row index.Row) int {
		if i := slices.IndexFunc(sevs, func(v string) bool { return strings.EqualFold(v, row.Severity) }); i >= 0 {
			return i
		}
		return len(sevs)
	}
	slices.SortFunc(rows, func(a, b index.Row) int {
		return cmp.Or(rank(a)-rank(b), store.CompareIDs(a.Dir, b.Dir))
	})
	return rows, nil
}

// exportPage is the export page's data; form, when not nil, is what the
// user had ticked.
func (s *Server) exportPage(r *http.Request, form url.Values) (*page, error) {
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		return nil, err
	}
	rows, err := s.Index.Rows(index.Query{EngID: p.Eng.ID, Sort: "severity"})
	if err != nil {
		return nil, err
	}
	gone, err := s.Index.Rows(index.Query{EngID: p.Eng.ID, Status: workflow.Withdrawn}) // by ID
	if err != nil {
		return nil, err
	}
	if rows, err = s.withUnlisted(p.Eng.ID, rows, gone); err != nil {
		return nil, err
	}
	v := &p.ExportV
	for _, row := range gone {
		// ticked only by hand: what a client reads of them is a choice
		wr := wdRow{Dir: row.Dir, ID: row.ID, Title: row.Title, Type: withdrawnAs(row.Meta), On: checkedIn(form, "withdrawn", row.Dir)}
		if w := row.Meta.Withdrawn; w != nil {
			wr.DuplicateOf = w.DuplicateOf
		}
		if wr.On {
			v.WdTicked++
		}
		v.Withdrawn = append(v.Withdrawn, wr)
	}
	v.Enabled = s.Export != nil
	v.CanSend = v.Enabled && !p.Eng.Archived
	v.CanSetup = v.Enabled && p.Director
	v.CanIssue = s.noIssue(p.Eng) == ""
	v.exporters, v.LoadErrors = s.exporters()
	// the job before the versions, the states and the history: one that ends in
	// between is still shown as running, and its last poll brings them
	v.Job = s.latestJob(p.User.Username, p.Eng.ID)
	if v.Issued, err = s.issuedPanel(p.User, p.Eng.ID, p.Eng.Archived); err != nil { // asks the role there
		return nil, err
	}
	for _, d := range downloads {
		group := &v.Downloads
		if d.Data {
			group = &v.Data
		}
		*group = append(*group, destCard{ID: d.ID, Name: d.Name, Sub: d.Sub, Disabled: s.downloadOff(d)})
	}
	for _, ex := range v.exporters {
		v.Dests = append(v.Dests, destCard{ID: ex.ID, Name: ex.Name, Sub: destSub(ex), Disabled: !v.CanSend})
	}
	keys := map[string][]string{}
	d := s.Store.DB()
	for _, row := range rows {
		if !workflow.Active(row.Status) {
			continue // a withdrawn finding is no finding of a report
		}
		pr := pickRow{Dir: row.Dir, ID: row.ID, Title: row.Title, Status: row.Status, Shown: row.Shown, Author: row.Author, Unreadable: row.Status == ""}
		pr.Off = !slices.Contains(exportable, row.Status)
		if form != nil {
			pr.On = !pr.Off && checkedIn(form, "finding", row.Dir)
		} else {
			// a report of the page as it opens lacks no finished finding; what
			// a service gets of them all is fitting's
			pr.On = !pr.Off
		}
		if !pr.Off {
			v.Pickable++
		}
		if pr.On {
			v.Ticked++
		}
		svcs, ok := keys[row.Author]
		if !ok && d != nil && row.Author != "" {
			conns, _ := d.Connections(row.Author)
			for _, c := range conns {
				if strings.Contains(c.Service, "@") { // keys bound to no host are never sent
					svcs = append(svcs, c.Service)
				}
			}
			keys[row.Author] = svcs
		}
		pr.OwnKey = len(svcs) > 0
		pr.Keys = "server key"
		if pr.OwnKey {
			pr.Keys = "own key · " + strings.Join(svcs, ", ")
		}
		v.Picks = append(v.Picks, pr)
	}
	if d != nil {
		recs, err := d.Exports(p.Eng.ID, 20)
		if err != nil {
			return nil, err
		}
		files := s.exports.files(p.User.Username, p.Eng.ID)
		for _, rec := range recs {
			h := s.historyRowOf(p, rec)
			if tok := files[rec.ID]; tok != "" {
				h.Download = "/e/" + p.Eng.ID + "/export/download/" + tok
			}
			v.History.Rows = append(v.History.Rows, h)
		}
	}
	return p, nil
}

func itemsOf(rec db.ExportRecord) []store.SentItem {
	var items []store.SentItem
	json.Unmarshal([]byte(rec.Findings), &items)
	return items
}

func stateOf(rec db.ExportRecord, items []store.SentItem) string {
	if rec.OK {
		return "ok"
	}
	if slices.ContainsFunc(items, func(it store.SentItem) bool { return it.OK }) {
		return "partial"
	}
	return "failed"
}

// retryURL is where a failed send is sent again ("" when it can't be).
func (s *Server) retryURL(p *page, rec db.ExportRecord) string {
	if rec.OK || strings.HasPrefix(rec.Destination, "download:") || !p.ExportV.CanSend || !slices.ContainsFunc(itemsOf(rec), store.SentItem.Retryable) {
		return ""
	}
	if _, ok := findExporter(p.ExportV.exporters, rec.Destination); !ok {
		return ""
	}
	return "/e/" + p.Eng.ID + "/export/history/" + strconv.FormatInt(rec.ID, 10) + "/retry"
}

func (s *Server) historyRowOf(p *page, rec db.ExportRecord) historyRow {
	items := itemsOf(rec)
	h := historyRow{When: when(rec.TS), By: rec.By, Dest: destName(p.ExportV.exporters, rec.Destination), N: len(items),
		SentAs: rec.SentAs, State: stateOf(rec, items), URL: rec.URL, Error: rec.Error, RetryURL: s.retryURL(p, rec)}
	if h.SentAs == "" {
		h.SentAs = "—"
	}
	return h
}

func (s *Server) exportForm(w http.ResponseWriter, r *http.Request) {
	var picked url.Values // back from the preview or a press: what was picked there
	if q := r.URL.Query(); q.Has("finding") || q.Has("withdrawn") {
		picked = q
	} else if it, ok := s.exports.job(auth.UserFrom(r.Context()).Username, r.PathValue("eng"), q.Get("job")); ok && it.ticks.any() {
		picked = it.ticks.form()
	}
	p, err := s.exportPage(r, picked)
	if err != nil {
		s.fail(w, err)
		return
	}
	// the result of a send: ?sent=<history id>[&dl=<file token>]
	if id, err := strconv.ParseInt(r.URL.Query().Get("sent"), 10, 64); err == nil {
		if rec, ok, _ := s.Store.DB().Export(id); ok && rec.Eng == p.Eng.ID {
			items := itemsOf(rec)
			res := &sendResult{Dest: destName(p.ExportV.exporters, rec.Destination), State: stateOf(rec, items), Items: items,
				Total: len(items), RetryURL: s.retryURL(p, rec), Viewer: p.User.Username}
			if ex, ok := findExporter(p.ExportV.exporters, rec.Destination); ok && ex.Service() {
				// it was sent beside one that cannot be read, which refuses a file
				if i := slices.IndexFunc(p.ExportV.Picks, func(pr pickRow) bool { return pr.Unreadable }); i >= 0 {
					p.Error = notRead(p.ExportV.Picks[i].Dir, store.ErrUnreadable)
				}
				if !rec.OK {
					res.Renew = "/settings#conn-" + ex.KeyName()
					if p.ExportV.CanSend && s.Export.Getenv(ex.TokenEnv()) != "" {
						res.ServerURL = "/e/" + p.Eng.ID + "/export/history/" + strconv.FormatInt(rec.ID, 10) + "/server"
					}
				}
			}
			for _, it := range items {
				if it.OK {
					res.Sent++
				}
				if it.Marked {
					res.Marked++
				}
			}
			if tok := r.URL.Query().Get("dl"); tok != "" {
				if f, ok := s.exports.get(p.User.Username, p.Eng.ID, tok); ok {
					res.Download, res.Filename = "/e/"+p.Eng.ID+"/export/download/"+tok, f.Filename
				}
			}
			p.ExportV.Result = res
		}
	}
	s.render(w, "export.html", p)
}
