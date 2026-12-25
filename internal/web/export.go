package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/events"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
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
	OwnKey                               bool   // the author has a personal key
	OOB                                  bool   // its state, beside the last poll of a job
}

// wdRow is a withdrawn finding in the picker: a ticked one is listed at the end
// of the report. Type is as shown, DuplicateOf an ID; "" for none.
type wdRow struct {
	Dir, ID, Title, Type, DuplicateOf string
	On                                bool
}

// ticks are what is ticked on the Export page: the folders of the findings, and
// of the withdrawn findings the report lists.
type ticks struct{ Findings, Withdrawn []string }

func ticksOf(form url.Values) ticks { return ticks{form["finding"], form["withdrawn"]} }

// form is t as a form or an address has it.
func (t ticks) form() url.Values {
	return url.Values{"finding": t.Findings, "withdrawn": t.Withdrawn}
}

// any reports whether anything is ticked.
func (t ticks) any() bool { return len(t.Findings)+len(t.Withdrawn) > 0 }

// sendItem is what became of one finding in a send (stored as JSON in the
// export history).
type sendItem struct {
	ID     string `json:"id"`
	Dir    string `json:"dir"`
	Author string `json:"author"`
	SentAs string `json:"sent_as"` // the author (own key), "server" or "" (a file)
	OK     bool   `json:"ok"`
	Marked bool   `json:"marked"`
	Error  string `json:"error,omitempty"` // why it is not sent, or not marked
	URL    string `json:"url,omitempty"`
	Action string `json:"action,omitempty"` // created | updated (a page or issue)
	// Retried: a failed finding sent again by a later send, never twice
	Retried bool `json:"retried,omitempty"`
}

// retryable: failed and not sent again since.
func (it sendItem) retryable() bool { return !it.OK && !it.Retried }

// sendResult is a send as the result panel shows it.
type sendResult struct {
	Dest, State        string // ok | partial | failed
	Items              []sendItem
	Sent, Total        int
	Marked             int
	Download, Filename string
	RetryURL           string
	ServerURL          string // sends a failed finding again with the server's key ("" without one)
	Renew              string // where the viewer renews their key for the service
	Viewer             string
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

// downloads are the built-in files.
var downloads = []builtin{
	{ID: "pdf", Name: "PDF report", Sub: "pandoc · xelatex", Pandoc: true},
	{ID: "docx", Name: "Word report", Sub: "pandoc · docx", Pandoc: true},
	{ID: "zip", Name: "Confluence import", Sub: "ZIP · HTML + images"},
	{ID: "full", Name: "Full export", Sub: "ZIP · findings + git"},
	{ID: "csv", Name: "CSV", Sub: "csv · summary", Data: true},
	{ID: "json", Name: "JSON", Sub: "json · full", Data: true},
	{ID: "sarif", Name: "SARIF", Sub: "sarif · 2.1.0", Data: true},
}

// downloadOff: this server can't make the built-in file d.
func (s *Server) downloadOff(d builtin) bool {
	return (d.Pandoc || d.Data) && s.Export == nil || d.Pandoc && s.Export.PandocPath == ""
}

// exportable statuses: only finished findings leave YARS.
var exportable = []string{"complete", "reported"}

// exportKeep is how long a finished file waits for its download.
const exportKeep = 10 * time.Minute

// exportUserMax is how many bytes of finished files one user may have
// waiting (one file is at most 100 MiB, export's own limit).
const exportUserMax = 256 << 20

// exportSweepEvery is how often expired files are dropped.
const exportSweepEvery = time.Minute

// exportCache keeps finished files for exportKeep so the result page can
// offer the download, and the reports made in the background (jobs) from their
// press to that download. Only the exporting user may fetch a file or see a
// job, and only under the engagement it was made in. A user's files are
// capped in bytes (the oldest go first), and expired ones are dropped by
// sweep, which the server runs on a timer. A job queued or running neither
// expires nor counts against the cap; once it ends, its file or its failure
// is kept for exportKeep.
type exportCache struct {
	mu      sync.Mutex
	items   map[string]cachedExport
	seq     uint64           // counts puts: the order of a user's files
	now     func() time.Time // tests; nil = time.Now
	max     int64            // tests; 0 = exportUserMax
	jobsMax int              // tests; 0 = exportJobsMax
	every   time.Duration    // tests; 0 = exportSweepEvery
}

type cachedExport struct {
	madeFile
	user, eng string
	exp       time.Time
	seq       uint64
	// state is ready for a file; a job is queued, running, ready or failed.
	// name is what the job's slot shows, reason why it failed, and ticks what
	// it was pressed with when that is too much for an address
	state, name, reason string
	job                 bool
	ticks               ticks
}

// pending: a job still queued or running (no file yet, no expiry).
func (it cachedExport) pending() bool { return it.state == jobQueued || it.state == jobRunning }

func (c *exportCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// sweepLocked drops the expired files and ended jobs; the caller holds the
// lock.
func (c *exportCache) sweepLocked() {
	now := c.clock()
	for k, v := range c.items {
		if !v.pending() && now.After(v.exp) {
			delete(c.items, k)
		}
	}
}

// sweep drops the expired files.
func (c *exportCache) sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked()
}

// dropIssued drops the files kept of eng's issued version v, whoever issued it.
func (c *exportCache) dropIssued(eng, v string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, it := range c.items {
		if it.eng == eng && it.issued == v {
			delete(c.items, k)
		}
	}
}

// put keeps f for user under eng and returns its token. When the user's
// files are over the cap, their oldest are dropped; the new one always
// stays, since its send has happened.
func (c *exportCache) put(user, eng string, f madeFile) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	tok := c.addLocked(cachedExport{madeFile: f, user: user, eng: eng, exp: c.clock().Add(exportKeep), state: jobReady})
	c.capLocked(user, tok)
	return tok
}

// addLocked keeps it under a new token (after a sweep); the caller holds the
// lock.
func (c *exportCache) addLocked(it cachedExport) string {
	b := make([]byte, 16)
	rand.Read(b)
	tok := hex.EncodeToString(b)
	if c.items == nil {
		c.items = map[string]cachedExport{}
	}
	c.sweepLocked()
	c.seq++
	it.seq = c.seq
	c.items[tok] = it
	return tok
}

// capLocked drops user's oldest files while their bytes are over the cap,
// never keep and never a job still pending; the caller holds the lock.
func (c *exportCache) capLocked(user, keep string) {
	max := c.max
	if max <= 0 {
		max = exportUserMax
	}
	for {
		var total int64
		oldest := ""
		for k, v := range c.items {
			if v.user != user {
				continue
			}
			total += int64(len(v.Data))
			if k != keep && !v.pending() && (oldest == "" || v.seq < c.items[oldest].seq) {
				oldest = k
			}
		}
		if total <= max || oldest == "" {
			return
		}
		delete(c.items, oldest)
	}
}

// get is the file tok names, for the user who made it and under the
// engagement it was made in; anything else (another user, another
// engagement, expired, unknown, a job without its file, a send to a service) is
// not found, all alike.
func (c *exportCache) get(user, eng, tok string) (export.Result, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.items[tok]
	if !ok || it.user != user || it.eng != eng || it.state != jobReady || it.sent != nil || c.clock().After(it.exp) {
		return export.Result{}, false
	}
	return it.Result, true
}

// files is the tokens of the files user can fetch under eng, by their rows in
// the export history.
func (c *exportCache) files(user, eng string) map[int64]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	toks := map[int64]string{}
	for tok, it := range c.items {
		if it.row != 0 && it.user == user && it.eng == eng && it.state == jobReady && it.sent == nil && !c.clock().After(it.exp) {
			toks[it.row] = tok
		}
	}
	return toks
}

// len is the number of files kept, expired ones not yet swept included.
func (c *exportCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

// bytes is how much user's files hold.
func (c *exportCache) bytes(user string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var n int64
	for _, v := range c.items {
		if v.user == user {
			n += int64(len(v.Data))
		}
	}
	return n
}

// keepExport caches a finished file for its download and starts the sweep
// worker with the first one (startSweep; a job starts it too).
func (s *Server) keepExport(user, eng string, f madeFile) string {
	s.startSweep()
	return s.exports.put(user, eng, f)
}

// startSweep starts the export cache's sweep worker (once; it ends on Close
// and holds only the cache while it waits).
func (s *Server) startSweep() {
	s.sweepOnce.Do(func() {
		stop, c := s.stop, &s.exports
		every := c.every
		if every <= 0 {
			every = exportSweepEvery
		}
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					c.sweep()
				}
			}
		}()
	})
}

func (s *Server) routesExport(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/export", s.exportForm)
	mux.HandleFunc("POST /e/{eng}/export", s.exportRun)
	mux.HandleFunc("GET /e/{eng}/export/download/{tok}", s.exportDownload)
	mux.HandleFunc("GET /e/{eng}/export/job/{tok}", s.exportJob)
	mux.HandleFunc("GET /e/{eng}/export/preview", s.exportPreview)
	mux.HandleFunc("GET /e/{eng}/export/brand.css", s.brandCSS)
	mux.HandleFunc("POST /e/{eng}/export/history/{id}/retry", s.exportRetry)
	mux.HandleFunc("POST /e/{eng}/export/history/{id}/server", s.exportServerKey)
	s.routesExportSetup(mux)
	s.routesBrands(mux)
	s.routesIssue(mux)
}

// noEngagement reports whether eng is gone. The exports kept in memory outlive
// a deletion, and the team's gate lets directors and admins pass for any ID.
func (s *Server) noEngagement(eng string) bool {
	_, err := s.Store.Engagement(eng)
	return errors.Is(err, store.ErrNotFound)
}

func (s *Server) exportDownload(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	res, ok := s.exports.get(auth.UserFrom(r.Context()).Username, eng, r.PathValue("tok"))
	if !ok || s.noEngagement(eng) {
		http.NotFound(w, r)
		return
	}
	sendFile(w, res)
}

// sendFile sends an export kept in memory.
func sendFile(w http.ResponseWriter, res export.Result) {
	fileHeader(w, res)
	w.Write(res.Data)
}

// fileHeader sets the headers of an export's download.
func fileHeader(w http.ResponseWriter, res export.Result) {
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(res.Filename, `"`, "")))
	w.Header().Set("Cache-Control", "no-store")
	// opened in the browser (an HTML file), it runs nothing as YARS
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self'")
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
		pr := pickRow{Dir: row.Dir, ID: row.ID, Title: row.Title, Status: row.Status, Shown: row.Shown, Author: row.Author}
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

func itemsOf(rec db.ExportRecord) []sendItem {
	var items []sendItem
	json.Unmarshal([]byte(rec.Findings), &items)
	return items
}

func stateOf(rec db.ExportRecord, items []sendItem) string {
	if rec.OK {
		return "ok"
	}
	if slices.ContainsFunc(items, func(it sendItem) bool { return it.OK }) {
		return "partial"
	}
	return "failed"
}

// retryURL is where a failed send is sent again ("" when it can't be).
func (s *Server) retryURL(p *page, rec db.ExportRecord) string {
	if rec.OK || strings.HasPrefix(rec.Destination, "download:") || !p.ExportV.CanSend || !slices.ContainsFunc(itemsOf(rec), sendItem.retryable) {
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
			if ex, ok := findExporter(p.ExportV.exporters, rec.Destination); ok && ex.Service() && !rec.OK {
				res.Renew = "/settings#conn-" + ex.KeyName()
				if p.ExportV.CanSend && s.Export.Getenv(ex.TokenEnv()) != "" {
					res.ServerURL = "/e/" + p.Eng.ID + "/export/history/" + strconv.FormatInt(rec.ID, 10) + "/server"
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

const noTicks = "select at least one finding"

// picked loads the chosen findings; each must be complete or reported
// (and in the destination's statuses, when given).
func (s *Server) picked(eng string, dirs []string, statuses []string) ([]store.FindingRef, string) {
	if len(dirs) == 0 {
		return nil, noTicks
	}
	var refs []store.FindingRef
	for _, d := range dirs {
		ref, err := s.Store.Finding(eng, d)
		if err != nil {
			return nil, "unknown finding " + d
		}
		st := ref.F.Meta.Status
		if !slices.Contains(exportable, st) || (statuses != nil && !slices.Contains(statuses, st)) {
			return nil, ref.F.Meta.ID + " is " + st
		}
		if !slices.ContainsFunc(refs, func(r store.FindingRef) bool { return r.Dir == ref.Dir }) { // named twice: once
			refs = append(refs, ref)
		}
	}
	return refs, ""
}

// pickedWithdrawn loads the ticked withdrawn findings, once each and by ID;
// each must be withdrawn. None ticked is none.
func (s *Server) pickedWithdrawn(eng string, dirs []string) ([]store.FindingRef, string) {
	var refs []store.FindingRef
	for _, d := range dirs {
		ref, err := s.Store.Finding(eng, d)
		if err != nil {
			return nil, "unknown finding " + d
		}
		if st := ref.F.Meta.Status; st != workflow.Withdrawn {
			return nil, ref.F.Meta.ID + " is " + st
		}
		if !slices.ContainsFunc(refs, func(r store.FindingRef) bool { return r.Dir == ref.Dir }) {
			refs = append(refs, ref)
		}
	}
	slices.SortFunc(refs, func(a, b store.FindingRef) int { return store.CompareIDs(a.Dir, b.Dir) })
	return refs, ""
}

// pickedTicks loads all that is ticked: picked and pickedWithdrawn.
func (s *Server) pickedTicks(eng string, t ticks, statuses []string) (refs, wd []store.FindingRef, msg string) {
	if refs, msg = s.picked(eng, t.Findings, statuses); msg == "" {
		wd, msg = s.pickedWithdrawn(eng, t.Withdrawn)
	}
	return refs, wd, msg
}

// pickedReport loads all that is ticked for a document that is not sent: the
// preview, a download, an issued version. It may have no finding when the
// engagement has none to tick; where there is a finished one, or one that
// cannot be read, a report without a tick is a mistake.
func (s *Server) pickedReport(eng string, t ticks) (refs, wd []store.FindingRef, msg string) {
	if len(t.Findings) > 0 {
		return s.pickedTicks(eng, t, nil)
	}
	dirs, err := s.Store.FindingDirs(eng)
	if err != nil {
		s.log().Error("export: the findings are not listed", "eng", eng, "err", err)
		return nil, nil, "the findings cannot be read"
	}
	for _, d := range dirs {
		ref, err := s.Store.Finding(eng, d)
		if err != nil {
			return nil, nil, store.LogID(d) + " cannot be read"
		}
		if slices.Contains(exportable, ref.F.Meta.Status) {
			return nil, nil, noTicks
		}
	}
	wd, msg = s.pickedWithdrawn(eng, t.Withdrawn)
	return nil, wd, msg
}

// appendixRows is all that a report says of the withdrawn findings wd: never why.
func appendixRows(wd []store.FindingRef) []export.AppendixRow {
	var rows []export.AppendixRow
	for _, ref := range wd {
		row := export.AppendixRow{Title: ref.F.Meta.Title}
		if w := ref.F.Meta.Withdrawn; w != nil {
			row.Type, row.DuplicateOf = w.Type, w.DuplicateOf
		}
		rows = append(rows, row)
	}
	return rows
}

// noAppendix refuses the withdrawn findings wd for a destination that has no
// place for them ("" when it has, or there are none): a service, which gets
// each finding alone, a script and a data file.
func noAppendix(ex export.Exporter, wd []store.FindingRef) string {
	if len(wd) > 0 && (ex.Service() || ex.Type == "script" || ex.Type == "data") {
		return ex.Name + " takes no withdrawn findings"
	}
	return ""
}

// maySend refuses a send to a destination when one of refs is not u's to
// send: only a finding's author, a director or a lead of the engagement eng
// sends it (and so marks it reported). One such finding refuses the whole
// send, before any key is read and anything leaves. Downloads and the preview
// are the team's.
func (s *Server) maySend(u config.User, eng string, refs []store.FindingRef) string {
	u = s.Store.In(u, eng)
	for _, ref := range refs {
		if !workflow.CanReport(u, ref.F.Meta) {
			return ref.F.Meta.ID + ": only the author, a director or a lead can send a finding"
		}
	}
	return ""
}

// fitting is what a service gets when every finding is ticked, as the page
// opens: those in its statuses that u may send. The result lists each of them.
// When none fits it is dirs, and the refusal names the first. Not for a
// file: it would lack the others without a word.
func (s *Server) fitting(u config.User, eng string, dirs, statuses []string) []string {
	u = s.Store.In(u, eng)
	var fit []string
	for _, dir := range dirs {
		ref, err := s.Store.Finding(eng, dir)
		if err != nil {
			return dirs
		}
		if slices.Contains(statuses, ref.F.Meta.Status) && workflow.CanReport(u, ref.F.Meta) {
			fit = append(fit, dir)
		}
	}
	if fit == nil {
		return dirs
	}
	return fit
}

// reportTexts reads the engagement's report-level sections (Report tab).
func reportTexts(st *store.Store, eng string, cfg config.Config) []export.ReportText {
	var out []export.ReportText
	for _, n := range cfg.ReportSections {
		body, err := st.ReportSection(eng, n)
		if err != nil {
			// the section's name is the team's text: the engagement says where
			st.Log().Error("export: a report section is not read", "eng", eng, "err", err)
			continue
		}
		out = append(out, export.NewReportText(cfg, n, body))
	}
	return out
}

// brandsDir is where the server keeps its brands.
func (s *Server) brandsDir() string { return export.BrandsDir(s.Store.Repo().Dir) }

// exportInput is the report input for refs, reading their attachments, with the
// withdrawn findings wd listed at its end. The engagement's brand is read here,
// so a job that waited in the queue prints it as it is then; one that does not
// open refuses every report. An order of the findings that is not read leaves
// them by severity, with a line in the log where there are several.
func (s *Server) exportInput(eng store.Engagement, refs, wd []store.FindingRef) export.Input {
	in := export.Input{Engagement: eng, Cfg: s.conf(), Withdrawn: appendixRows(wd)}
	in.Brand, in.BrandErr = export.OpenBrand(s.brandsDir(), eng.Brand)
	in.Report = reportTexts(s.Store, eng.ID, in.Cfg)
	in.Order, _, in.OrderErr = s.Store.ReportOrder(eng.ID)
	if in.OrderErr != nil && len(refs) > 1 {
		s.Store.Log().Error("export: the order of the findings is not read", "eng", eng.ID, "err", in.OrderErr)
	}
	if in.Scope, in.ScopeErr = s.Store.Scope(eng.ID); in.ScopeErr != nil {
		s.Store.Log().Error("export: the targets are not read", "eng", eng.ID, "err", in.ScopeErr)
	}
	if in.Coverage, in.CoverageErr = s.Store.ReportCoverage(eng.ID); in.CoverageErr != nil {
		s.Store.Log().Error("export: the coverage is not read", "eng", eng.ID, "err", in.CoverageErr)
	}
	var err error
	if in.Testers, err = s.testersOf(eng); err != nil { // the cover names the authors then
		s.Store.Log().Error("export: the testers are not read", "eng", eng.ID, "err", err)
	}
	for _, ref := range refs {
		in.Findings = append(in.Findings, ref.F)
	}
	in.Attachment = s.attachments(eng.ID, refs, nil)
	in.ReportAttachment = s.reportAttachments(eng.ID, nil)
	return in
}

// reportAttachments reads the pictures of eng's report sections for a report.
// unread, when not nil, is called for one that is there and cannot be read, as
// for attachments.
func (s *Server) reportAttachments(eng string, unread func()) func(string) ([]byte, bool) {
	return func(rel string) ([]byte, bool) {
		b, err := s.Store.ReadReportAttachment(eng, rel)
		if err != nil && unread != nil && !errors.Is(err, store.ErrNotFound) {
			unread()
		}
		return b, err == nil
	}
}

// attachments reads the attachments of refs, findings of eng, for a report.
// unread, when not nil, is told the ID of a finding with a file that is there
// and cannot be read; one that is not there is the finding's own gap.
func (s *Server) attachments(eng string, refs []store.FindingRef, unread func(id string)) func(*finding.Finding, string) ([]byte, bool) {
	dirOf := map[*finding.Finding]string{}
	for _, ref := range refs {
		dirOf[ref.F] = ref.Dir
	}
	return func(f *finding.Finding, rel string) ([]byte, bool) {
		b, err := s.Store.ReadAttachment(eng, dirOf[f], rel)
		if err != nil && unread != nil && !errors.Is(err, store.ErrNotFound) {
			unread(f.Meta.ID)
		}
		return b, err == nil
	}
}

// exportLimit is the time limit of an export made in its request.
func (s *Server) exportLimit() time.Duration {
	if s.Export != nil && s.Export.Timeout > 0 {
		return s.Export.Timeout
	}
	return 120 * time.Second // export.Runner's default
}

// liftDeadline lets an export outlive the server's write timeout.
func (s *Server) liftDeadline(w http.ResponseWriter) {
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.exportLimit() + 30*time.Second))
}

func (s *Server) exportRun(w http.ResponseWriter, r *http.Request) {
	s.liftDeadline(w)
	r.ParseForm()
	p, err := s.exportPage(r, r.PostForm)
	if err != nil {
		s.fail(w, err)
		return
	}
	fail := func(status int, msg string) {
		p.Error = msg
		s.renderStatus(w, status, "export.html", p)
	}
	if dl := r.PostForm.Get("download"); dl != "" {
		i := slices.IndexFunc(downloads, func(d builtin) bool { return d.ID == dl })
		if i < 0 || s.downloadOff(downloads[i]) {
			fail(http.StatusBadRequest, "unknown download "+dl)
			return
		}
		d := downloads[i]
		refs, wd, msg := s.pickedReport(p.Eng.ID, ticksOf(r.PostForm))
		if msg == "" && d.Data {
			msg = noAppendix(export.Exporter{Name: d.Name, Type: "data"}, wd)
		}
		if msg != "" {
			fail(http.StatusBadRequest, msg)
			return
		}
		if d.Pandoc { // made in the background: the page shows it
			s.queueJob(w, r, p, jobWork{name: d.Name, dest: "download:" + dl, pdf: dl == "pdf", build: s.downloadJob(p.User, p.Eng.ID, dl, ticks{dirsOf(refs), dirsOf(wd)})}, fail)
			return
		}
		if dl == "full" {
			s.downloadFull(w, r, p, refs, wd, fail)
			return
		}
		began := time.Now()
		res, err := s.download(r.Context(), dl, p.Eng, refs, wd, func() { s.liftDeadline(w) })
		s.record(p.User, p.Eng.ID, "download:"+dl, refs, len(wd), err, nil, began)
		if err != nil {
			fail(http.StatusInternalServerError, "export failed: "+err.Error())
			return
		}
		sendFile(w, res)
		return
	}
	ex, ok := findExporter(p.ExportV.exporters, r.PostForm.Get("dest"))
	if !ok {
		fail(http.StatusBadRequest, "choose a destination")
		return
	}
	if !p.ExportV.CanSend {
		fail(http.StatusForbidden, store.ErrArchived.Error())
		return
	}
	t := ticksOf(r.PostForm)
	// all of them, and none that went back since the page was opened
	if n := p.ExportV.Pickable; ex.Service() && p.ExportV.Ticked == n && len(t.Findings) == n {
		t.Findings = s.fitting(p.User, p.Eng.ID, t.Findings, ex.Statuses)
	}
	refs, wd, msg := s.pickedTicks(p.Eng.ID, t, ex.Statuses)
	if msg == "" {
		msg = noAppendix(ex, wd)
	}
	if msg != "" {
		fail(http.StatusBadRequest, msg)
		return
	}
	if msg := s.maySend(p.User, p.Eng.ID, refs); msg != "" {
		fail(http.StatusForbidden, msg)
		return
	}
	if ex.Type == "pandoc" { // made in the background: the page shows it
		s.queueJob(w, r, p, jobWork{name: ex.Name, dest: ex.ID, pdf: ex.PDF(), build: s.sendJob(p.User, p.Eng.ID, ex, ticks{dirsOf(refs), dirsOf(wd)}, nil)}, fail)
		return
	}
	s.sendAndShow(w, r, p, ex, refs, wd, false)
}

// zipSlot waits for one of the export workers: the ZIPs count among the
// exports running at once.
func (s *Server) zipSlot(ctx context.Context) (release func(), err error) {
	if s.Export == nil {
		return func() {}, nil
	}
	return s.Export.Slot(ctx)
}

// download makes one of the built-in files but the full ZIP (buildFull). The
// ZIP first waits, at most exportLimit, for an export worker: waited is called
// after that, so the caller can give the answer its whole time again.
func (s *Server) download(ctx context.Context, id string, eng store.Engagement, refs, wd []store.FindingRef, waited func()) (export.Result, error) {
	in := s.exportInput(eng, refs, wd)
	switch id {
	case "pdf", "docx", "csv", "json", "sarif":
		if s.Export == nil {
			return export.Result{}, errors.New("exporting is not set up on this server")
		}
		typ := "pandoc"
		if slices.Contains(export.DataFormats, id) {
			typ = "data"
		}
		return s.Export.Run(ctx, export.Exporter{ID: id, Name: id, Type: typ, Format: id}, in)
	case "zip":
		wait, cancel := context.WithTimeout(ctx, s.exportLimit())
		defer cancel()
		release, err := s.zipSlot(wait)
		if err != nil {
			return export.Result{}, err
		}
		defer release()
		waited()
		return export.HTMLZip(in)
	}
	return export.Result{}, fmt.Errorf("unknown download %q", id)
}

// ctxWriter writes to w until ctx ends, so a copy does not outlive the request
// it is for.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c ctxWriter) Write(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, errors.New("export cancelled")
	}
	return c.w.Write(p)
}

// buildFull writes the engagement's Full ZIP to f. It first waits, at most
// exportLimit, for an export worker and the engagement's lock: waited is called
// after that. The build has no time limit, as the evidence can be gigabytes; it
// keeps the worker, so it ends with ctx.
func (s *Server) buildFull(ctx context.Context, f *os.File, eng store.Engagement, refs, wd []store.FindingRef, waited func()) (export.Result, error) {
	wait, cancel := context.WithTimeout(ctx, s.exportLimit())
	defer cancel()
	release, err := s.zipSlot(wait)
	if err != nil {
		return export.Result{}, err
	}
	defer release()
	repo, err := s.Store.EngRepo(eng.ID)
	if err != nil {
		return export.Result{}, err
	}
	// one moment of the repository: a save or a push waits, as for a backup. A
	// purge may hold the lock for hours, so this wait ends with the request or
	// its time: it keeps an export worker
	lock := func() (func(), error) {
		unlock, err := s.Store.LockEngagementContext(wait, eng.ID)
		switch {
		case err != nil && ctx.Err() != nil:
			return nil, errors.New("export not started: cancelled")
		case err != nil:
			return nil, errors.New("export not started: the engagement is busy")
		}
		waited()
		return unlock, nil
	}
	state := func() ([]byte, error) { return s.Store.ZipState(eng.ID) }
	open := func(p store.Pointer) (io.ReadCloser, error) { return s.Store.OpenPointer(eng.ID, p) }
	return export.FullZip(ctxWriter{ctx, f}, s.exportInput(eng, refs, wd), repo.Dir, lock, state, open)
}

// downloadFull answers with the Full ZIP. It is built whole first, in a
// temporary file of the server's own (0600, in TMPDIR): a build that fails is
// an error page, never a broken download. It is then sent without the export
// worker and the lock, which a slow client would keep.
func (s *Server) downloadFull(w http.ResponseWriter, r *http.Request, p *page, refs, wd []store.FindingRef, fail func(status int, msg string)) {
	began := time.Now()
	var res export.Result
	var n int64
	f, err := os.CreateTemp("", "yars-full-*.zip")
	if err == nil {
		defer func() { f.Close(); os.Remove(f.Name()) }()
		res, err = s.buildFull(r.Context(), f, p.Eng, refs, wd, func() { clearDeadlines(w) })
	}
	if err == nil {
		n, err = f.Seek(0, io.SeekCurrent) // its size
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	s.record(p.User, p.Eng.ID, "download:full", refs, len(wd), err, nil, began)
	if err != nil {
		s.liftDeadline(w)
		fail(http.StatusInternalServerError, "export failed: "+err.Error())
		return
	}
	fileHeader(w, res)
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	if err := sendBuilt(w, f, s.uploadIdleTime()); err != nil {
		// as a backup's: broken rather than silently short
		s.log().Warn("export: the download ended part way", "eng", p.Eng.ID, "user", p.User.Username, "err", err)
		panic(http.ErrAbortHandler)
	}
}

// senderKey is the author's own key for service (a destination's KeyName:
// the service at one host) when they keep one ("user:token", or a token
// alone: a personal access token of a self-hosted service, and on Atlassian's
// Cloud used with their e-mail or name), otherwise nil: the server's key. sentAs
// names whose key it is. Only an author who keeps no key is sent with the
// server's: a key that is stored and cannot be read gives failed, the reason
// the finding is not sent (the sender may then pick the server's key).
func (s *Server) senderKey(author, service string) (creds *export.Creds, sentAs, failed string) {
	d := s.Store.DB()
	_, host, bound := strings.Cut(service, "@")
	if d == nil || author == "" || !bound {
		return nil, "server", ""
	}
	enc, ok, err := d.Connection(author, service)
	if err != nil {
		return nil, author, author + ": personal key not read"
	}
	if !ok {
		return nil, "server", ""
	}
	key := ""
	if box, err := s.secrets(); err == nil {
		key, _ = box.Decrypt(enc)
	}
	if key == "" {
		return nil, author, author + ": personal key unreadable"
	}
	if user, tok, found := strings.Cut(key, ":"); found && user != "" && tok != "" {
		return &export.Creds{User: user, Token: tok}, author, ""
	}
	if !export.Cloud(host) {
		return &export.Creds{Token: key}, author, ""
	}
	login := author
	if u, ok, _ := d.User(author); ok && u.Email != "" {
		login = u.Email
	}
	return &export.Creds{User: login, Token: key}, author, ""
}

// send delivers refs to a destination (deliver) and keeps a file it made for
// its download. It returns the history id and the file's download token (""
// for none).
func (s *Server) send(ctx context.Context, u config.User, eng store.Engagement, ex export.Exporter, refs, wd []store.FindingRef, serverKey bool) (int64, string) {
	f, err := s.deliver(ctx, u, eng, ex, refs, wd, serverKey)
	if err != nil || f.sent != nil {
		return f.row, ""
	}
	return f.row, s.keepExport(u.Username, eng.ID, f)
}

// deliver sends refs to a destination: a service gets each finding with its
// author's key (the server's with serverKey), updating the page or issue it
// became before; a file destination makes one file, which lists the withdrawn
// findings wd (a service has no place for them: noAppendix). Findings that
// arrived are marked reported when the destination says so, but none that changed
// since it was read for the send. A service can take minutes for many findings,
// so each is read again when its turn comes (sendable), and one that may not
// leave any more is not sent. It returns the
// history row with the file, or with how many findings a service got, and why
// the file was not made. A file a stop of the server cut off (a job's) is no
// failure of the account's: nothing is marked or recorded, and the error is
// errStopping. A stop ends a job's send to a service after the finding being
// sent (pastStop): what arrived is marked and recorded.
func (s *Server) deliver(ctx context.Context, u config.User, eng store.Engagement, ex export.Exporter, refs, wd []store.FindingRef, serverKey bool) (madeFile, error) {
	began := time.Now()
	items := make([]sendItem, len(refs))
	for i, ref := range refs {
		items[i] = sendItem{ID: ref.F.Meta.ID, Dir: ref.Dir, Author: ref.F.Meta.Author}
	}
	refs = slices.Clone(refs)          // as each is sent
	files := make([]string, len(refs)) // its attachments then (store.AttachmentsHash)
	readFiles := func(i int) {
		var err error
		if files[i], err = s.Store.AttachmentsHash(eng.ID, refs[i].Dir); err != nil { // the text is compared all the same
			s.log().Error("export: the attachments of a finding are not listed", "eng", eng.ID, "finding", refs[i].F.Meta.ID, "err", err)
		}
	}
	var out madeFile
	var fileErr error
	d := s.Store.DB()
	if ex.Service() {
		out.sent = &sentCount{total: len(refs)}
		pause := false    // the service asked for one: more requests only make it longer
		noStatus := false // Jira gave none: another read could take as long
		for i, ref := range refs {
			if stopping(ctx) {
				items[i].Error = "not sent: the server stopped"
				continue
			}
			if pause {
				items[i].Error = "not sent: the service asked for a pause"
				continue
			}
			now, msg := s.sendable(u, eng.ID, ref.Dir, ex.Statuses)
			if msg != "" {
				items[i].Error = "not sent: " + msg
				continue
			}
			ref, refs[i] = now, now
			readFiles(i)
			fid := ref.F.Meta.ID
			in := s.exportInput(eng, refs[i:i+1], nil)
			in.SkipStatus = noStatus
			row := func(it export.Item) db.ExportRemote {
				return db.ExportRemote{Destination: ex.ID, Eng: eng.ID, Finding: fid, Target: ex.Target(), RemoteID: it.Remote.ID, Version: it.Remote.Version, URL: it.URL}
			}
			if serverKey {
				items[i].SentAs = "server"
			} else {
				var failed string
				if in.Creds, items[i].SentAs, failed = s.senderKey(ref.F.Meta.Author, ex.KeyName()); failed != "" {
					// nothing reaches the service: not with the server's login either
					s.log().Warn("export: a personal key can't be read; the finding is not sent", "user", ref.F.Meta.Author, "eng", eng.ID, "finding", fid, "destination", ex.ID)
					items[i].Error = failed
					continue
				}
			}
			if d != nil {
				if rm, ok, err := d.ExportRemote(ex.ID, eng.ID, fid); err == nil && ok && rm.Target == ex.Target() {
					in.Known = map[string]export.Remote{fid: {ID: rm.RemoteID, Version: rm.Version}}
				}
				if ex.Type == "jira" {
					in.Files = d.ExportFiles(ex.ID, ex.Target(), eng.ID)
					// stored again after the run, which logs why it is not
					in.Sent = func(it export.Item) { _ = d.SetExportRemote(row(it)) }
				}
			}
			run, cancel := s.pastStop(ctx)
			res, err := s.Export.Run(run, ex, in)
			cancel()
			noStatus = noStatus || res.StatusFailed
			if err != nil {
				items[i].Error, pause = err.Error(), export.TooMany(err)
			} else {
				items[i].OK, items[i].URL = true, res.URL
				out.sent.ok++
			}
			// also the page a failed send made: the next send fills it
			if len(res.Items) == 1 && res.Items[0].Remote.ID != "" {
				it := res.Items[0]
				if err == nil {
					items[i].Action = it.Action
				}
				if d != nil {
					rm := row(it)
					if err := d.SetExportRemote(rm); err != nil {
						s.log().Error("export: the page or issue a finding became is not remembered", "eng", eng.ID, "finding", fid, "destination", ex.ID, "err", err)
					} else if ex.Type == "jira" {
						if it.Status.Name != "" {
							rm.Status, rm.StatusCat, rm.StatusRead = it.Status.Name, it.Status.Category, time.Now().UTC().Format(time.RFC3339)
							if _, err := d.SetExportStatus(rm); err != nil {
								s.log().Error("export: an issue's status is not stored", "eng", eng.ID, "finding", fid, "destination", ex.ID, "err", err)
							}
						}
						// also without a new status: the page shows the newest send's issue
						s.Events.Publish(events.Event{Eng: eng.ID, Fid: fid, Kind: events.Tracker})
					}
				}
			}
		}
	} else {
		for i := range refs {
			readFiles(i)
		}
		res, err := s.Export.Run(ctx, ex, s.exportInput(eng, refs, wd))
		if err != nil && stopping(ctx) {
			return madeFile{}, errStopping
		}
		for i := range items {
			if err != nil {
				items[i].Error = err.Error()
			} else {
				items[i].OK = true
			}
		}
		out.Result, fileErr = res, err
	}
	if ex.Marks() {
		for i, ref := range refs {
			if !items[i].OK || ref.F.Meta.Status != "complete" {
				continue
			}
			if err := s.Store.MarkExported(eng.ID, ref.Dir, ex.Name, ref.Full, files[i], u); err != nil {
				s.log().Error("export: a finding is not marked reported", "eng", eng.ID, "finding", ref.F.Meta.ID, "user", u.Username, "err", err)
				items[i].Error = "not marked reported"
				if d := (*workflow.Denied)(nil); errors.As(err, &d) || errors.Is(err, store.ErrArchived) { // else the log says it
					items[i].Error += ": " + err.Error()
				}
				continue
			}
			items[i].Marked = true
		}
	}
	out.row = s.record(u, eng.ID, ex.ID, refs, len(wd), nil, items, began)
	return out, fileErr
}

// sendable reads a finding again right before it goes to a service, and asks what
// the press was asked (exportRun): u's account still opens and sends it, the
// engagement is not archived, and the finding has a status the destination takes.
// msg says what is not so.
func (s *Server) sendable(u config.User, engID, dir string, statuses []string) (ref store.FindingRef, msg string) {
	if s.Store.Archived(engID) {
		return ref, store.ErrArchived.Error()
	}
	now, err := s.jobUser(u, engID)
	if refused := jobRefusal(""); errors.As(err, &refused) {
		return ref, refused.Error()
	} else if err != nil {
		s.log().Error("export: the sender's account is not read", "eng", engID, "user", u.Username, "err", err)
		return ref, "your account could not be read"
	}
	refs, msg := s.picked(engID, []string{dir}, statuses)
	if msg == "" {
		msg = s.maySend(now, engID, refs)
	}
	if msg != "" {
		return ref, msg
	}
	return refs[0], ""
}

// record writes the export history, the audit line and the export's line in
// the service log (it began at began). items nil: a download, whose findings
// all share err. listed is how many withdrawn findings the report lists: the
// audit line alone says it, as they are not sent.
func (s *Server) record(u config.User, eng, dest string, refs []store.FindingRef, listed int, err error, items []sendItem, began time.Time) int64 {
	if items == nil {
		for _, ref := range refs {
			it := sendItem{ID: ref.F.Meta.ID, Dir: ref.Dir, Author: ref.F.Meta.Author, OK: err == nil}
			if err != nil {
				it.Error = err.Error()
			}
			items = append(items, it)
		}
	}
	// the log's line: counts, the destination's ID and the time. Never the
	// destination's name or why a finding failed (the destination's own
	// words: a page's title, the remote's answer); the history has those
	sent := 0
	for _, it := range items {
		if it.OK {
			sent++
		}
	}
	level := slog.LevelInfo
	if sent < len(items) || err != nil {
		level = slog.LevelWarn
	}
	s.log().Log(context.Background(), level, "export finished", "eng", eng, "user", u.Username, "destination", dest,
		"findings", len(items), "sent", sent, "failed", len(items)-sent, "ms", time.Since(began).Milliseconds())
	d := s.Store.DB()
	if d == nil {
		return 0
	}
	rec := db.ExportRecord{By: u.Username, Eng: eng, Destination: dest, OK: true}
	if err != nil { // a report without findings has no item that says it
		rec.OK, rec.Error = false, err.Error()
	}
	var sentAs []string
	for _, it := range items {
		if !it.OK {
			rec.OK = false
			if rec.Error == "" {
				rec.Error = it.Error
			}
		}
		if rec.URL == "" {
			rec.URL = it.URL
		}
		if it.SentAs != "" && !slices.Contains(sentAs, it.SentAs) {
			sentAs = append(sentAs, it.SentAs)
		}
	}
	rec.SentAs = strings.Join(sentAs, ", ")
	b, _ := json.Marshal(items)
	rec.Findings = string(b)
	id, derr := d.AddExport(rec)
	if derr != nil {
		s.log().Error("export: the history entry is not written", "eng", eng, "user", u.Username, "err", derr)
	}
	detail := fmt.Sprintf("%s, %d findings", strings.TrimPrefix(dest, "download:"), len(refs))
	if listed > 0 {
		detail += fmt.Sprintf(", %d withdrawn", listed)
	}
	d.Audit(u.Username, "export", eng, detail)
	if !strings.HasPrefix(dest, "download:") { // sent to a destination
		ev := store.Event{Kind: store.EventExport, Actor: u.Username, Token: u.Token, Eng: eng, Destination: dest, OK: rec.OK, Error: rec.Error, URL: rec.URL}
		for _, it := range items {
			ev.Findings = append(ev.Findings, it.ID)
		}
		s.Store.Emit(ev)
	}
	return id
}

// sendAndShow sends and shows the result page (a redirect, so reloading
// it never sends again).
func (s *Server) sendAndShow(w http.ResponseWriter, r *http.Request, p *page, ex export.Exporter, refs, wd []store.FindingRef, serverKey bool) {
	if ex.Service() {
		clearDeadlines(w) // each finding has exportLimit, and there can be many
	}
	id, tok := s.send(r.Context(), p.User, p.Eng, ex, refs, wd, serverKey)
	to := "/e/" + p.Eng.ID + "/export?sent=" + strconv.FormatInt(id, 10)
	if tok != "" {
		to += "&dl=" + tok
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// exportRetry sends a failed send's failed findings again. The history has no
// withdrawn findings, so the file lists none.
func (s *Server) exportRetry(w http.ResponseWriter, r *http.Request) { s.resend(w, r, false) }

// exportServerKey sends one failed finding of a send again with the
// server's key (form value dir).
func (s *Server) exportServerKey(w http.ResponseWriter, r *http.Request) { s.resend(w, r, true) }

func (s *Server) resend(w http.ResponseWriter, r *http.Request, serverKey bool) {
	s.liftDeadline(w)
	r.ParseForm()
	p, err := s.exportPage(r, nil)
	if err != nil {
		s.fail(w, err)
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	rec, ok, err := s.Store.DB().Export(id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok || rec.Eng != p.Eng.ID {
		http.NotFound(w, r)
		return
	}
	fail := func(status int, msg string) {
		p.Error = msg
		s.renderStatus(w, status, "export.html", p)
	}
	ex, found := findExporter(p.ExportV.exporters, rec.Destination)
	switch {
	case rec.OK || !found || (serverKey && !ex.Service()):
		fail(http.StatusBadRequest, "nothing to retry")
		return
	case !p.ExportV.CanSend:
		fail(http.StatusForbidden, store.ErrArchived.Error())
		return
	}
	var dirs []string
	items := itemsOf(rec)
	for i, it := range items {
		if it.retryable() && (!serverKey || it.Dir == r.PostForm.Get("dir")) {
			dirs = append(dirs, it.Dir)
			items[i].Retried = true
		}
	}
	if len(dirs) == 0 {
		fail(http.StatusBadRequest, "nothing to retry")
		return
	}
	refs, msg := s.picked(p.Eng.ID, dirs, ex.Statuses)
	if msg != "" {
		fail(http.StatusBadRequest, msg)
		return
	}
	// before the claim: a refused sender leaves the retry to the author
	if msg := s.maySend(p.User, p.Eng.ID, refs); msg != "" {
		fail(http.StatusForbidden, msg)
		return
	}
	b, _ := json.Marshal(items)
	// what pandoc makes is made in the background, and its job claims the
	// findings when it leaves the queue (sendJob): a job refused there, one the
	// server's stop ends, and one a crash ends while it waits leave the failed
	// send its Retry
	if ex.Type == "pandoc" {
		claim := &retryClaim{id: rec.ID, old: rec.Findings, claimed: string(b)}
		s.queueJob(w, r, p, jobWork{name: ex.Name, dest: ex.ID, pdf: ex.PDF(), build: s.sendJob(p.User, p.Eng.ID, ex, ticks{Findings: dirs}, claim)}, fail)
		return
	}
	// claim them first: a second click or another user finds them retried
	if ok, err := s.Store.DB().SwapExportFindings(rec.ID, rec.Findings, string(b)); err != nil || !ok {
		if err != nil {
			s.fail(w, err)
		} else {
			fail(http.StatusConflict, "already retried")
		}
		return
	}
	s.sendAndShow(w, r, p, ex, refs, nil, serverKey)
}

// exportPreview shows the report of the chosen findings as it will be
// sent or downloaded.
func (s *Server) exportPreview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := s.exportPage(r, q)
	if err != nil {
		s.fail(w, err)
		return
	}
	refs, wd, msg := s.pickedReport(p.Eng.ID, ticksOf(q))
	if msg != "" {
		p.Error = msg
		s.renderStatus(w, http.StatusBadRequest, "export.html", p)
		return
	}
	in := s.exportInput(p.Eng, refs, wd)
	if in.BrandErr != nil { // as the PDF: never in another brand
		p.Error = in.BrandErr.Error()
		s.renderStatus(w, http.StatusConflict, "export.html", p)
		return
	}
	p.ExportV.Report = template.HTML(export.Preview(in)) // every value escaped, Markdown without raw HTML
	p.ExportV.Picked = ticks{dirsOf(refs), dirsOf(wd)}
	// contents in the report's own order
	for i, f := range in.Ordered() {
		p.ExportV.Toc = append(p.ExportV.Toc, tocLink{No: i + 1, Anchor: "rp-" + f.Meta.ID, ID: f.Meta.ID, Title: f.Meta.Title})
	}
	p.ExportV.Chapters, p.ExportV.Appendices = in.Chapters(), in.AppendixTitles()
	s.render(w, "export_preview.html", p)
}

// brandCSS is the stylesheet of the preview's colours: the palette of the
// engagement's brand as the --rp-* variables style.css reads (a page has no
// inline style). A brand's name is in the report's bold, as in the PDF: the
// logo font is YARS's own. It is empty without a brand, and for one that does
// not open, whose preview is refused.
func (s *Server) brandCSS(w http.ResponseWriter, r *http.Request) {
	eng, err := s.Store.Engagement(r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store") // a saved brand shows at once
	b, err := export.OpenBrand(s.brandsDir(), eng.Brand)
	if err != nil || b.ID == "" {
		return
	}
	p := b.Palette() // six hex digits each, whatever the file holds
	fmt.Fprintf(w, ".sheet { --rp-cover: #%s; --rp-accent: #%s; --rp-text: #%s; --rp-faint: #%s; --rp-rule: #%s; --rp-mark: #%s; --rp-ink: #%s; }\n"+
		".sheet .rp-brand { font-family: var(--sans); font-weight: 700; }\n",
		p.Cover, p.Accent, p.Text, p.Faint, p.Rule, p.Mark, p.Ink)
}
