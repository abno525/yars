package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	scanner "github.com/abno525/yars/internal/scan"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// The Scans tab: the issues of the scanners' files that were imported into an
// engagement, in a table, the open one beside it. Its URL keeps the view
// (?state=&sev=&q=&issue=). Opening an issue swaps the preview alone
// (#scan-open): the table, its ticks and its scroll stay.

// scanAssetRows is how many assets the preview shows.
const scanAssetRows = 200

func (s *Server) routesScans(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/scans", s.withBoard(s.scans))
	mux.HandleFunc("GET /e/{eng}/scans/issues/{id}", s.withBoard(s.scanIssue))
	mux.HandleFunc("POST /e/{eng}/scans/issues/{id}/template", s.withBoard(s.scanTemplate))
	mux.HandleFunc("POST /e/{eng}/scans/import", s.withBoard(s.scanImport))
	mux.HandleFunc("POST /e/{eng}/scans/pick", s.withBoard(s.scanPick))
	mux.HandleFunc("POST /e/{eng}/scans/imports/{id}/remove", s.withBoard(s.scanRemove))
}

// scanQuery is the view a request asks for: State "" (new), taken, skipped or
// all; Sev "" (low and up), medium, high (each and up) or all; a search; the
// open issue; Offset, the first row of a Load more; and Rows, how many rows a
// pick's answer draws when they are more than a page.
type scanQuery struct {
	State, Sev, Q string
	Issue         int64
	Offset, Rows  int
}

// scanRowsMax is the most rows a pick's answer draws again.
const scanRowsMax = 5000

// scanRun is the outcome of a pick: how many issues the action was done with,
// and why it was not with the others.
type scanRun struct {
	Moved   int
	Skipped map[int64]string
}

// scanQueryOf reads a view; what it does not know is the default.
func scanQueryOf(v url.Values) scanQuery {
	q := scanQuery{State: v.Get("state"), Sev: v.Get("sev"), Q: searchText(v.Get("q"))}
	if !slices.Contains(scanStates, q.State) {
		q.State = ""
	}
	if _, ok := scanSevs[q.Sev]; !ok {
		q.Sev = ""
	}
	if id := v.Get("issue"); id != "" {
		q.Issue = scanID(id)
	}
	if n, err := strconv.Atoi(v.Get("offset")); err == nil && n > 0 {
		q.Offset = n
	}
	return q
}

// scanID is an issue's number in an address or a form; one that is no number
// is no issue's.
func scanID(s string) int64 {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return n
	}
	return -1
}

// values are the query of the view: the filters and the search.
func (q scanQuery) values() url.Values {
	v := url.Values{}
	setOrDel(v, "state", q.State)
	setOrDel(v, "sev", q.Sev)
	setOrDel(v, "q", q.Q)
	return v
}

// url is the page in this view with issue open (0 = none).
func (q scanQuery) url(eng string, issue int64) string {
	v := q.values()
	if issue > 0 {
		v.Set("issue", strconv.FormatInt(issue, 10))
	}
	return withQuery("/e/"+eng+"/scans", v)
}

func withQuery(path string, v url.Values) string {
	if e := v.Encode(); e != "" {
		return path + "?" + e
	}
	return path
}

// scanStates are the state filters, in their order, and scanSevs the severity
// choices: the last severity each shows, by its place in
// config.RatingSeverities.
var (
	scanStates = []string{"", "taken", "skipped", "all"}
	scanSevs   = map[string]int{"high": 1, "medium": 2, "": 3, "all": 4}
	scanLabels = map[string]string{"": "New", "taken": "Taken", "skipped": "Skipped", "all": "All"}
	scanTools  = map[string]string{"nessus": "Nessus", "burp": "Burp", "nmap": "Nmap", "nuclei": "Nuclei", "sarif": "SARIF", "csv": "CSV"}
)

// scansView is the tab: the Import panel, the filters, the table, the preview
// and the imports.
type scansView struct {
	URL, ImportURL string
	PickURL        string // where the ticked rows go, with the view
	Run            *scanRun
	ReadOnly       bool
	Error, Done    string // the Import panel's status
	Max            int64
	Filters        []link
	Sevs           []option
	Sev, State, Q  string
	Rows           []scanRow
	Offset         int
	MoreURL        string // the next rows ("" = none)
	MoreN          int    // how many rows that adds
	Open           scanOpen
	Imports        []scanImportRow
}

type scanRow struct {
	ID              int64
	URL, OpenURL    string // the page with the issue open; the preview alone
	Severity, Title string
	Source          string // "Nessus 57608"
	Assets, Fresh   string // "1,932"; "3": those that came since it was taken
	Ref, RefURL     string // the finding or the lead it became, or "Skipped"
	Cur             bool
	Acts            string // what the bar can do with it ("" = it has no box)
	Skip            string // why the last pick left it
	Upto            int    // the rows of the view drawn up to the end of this batch (its first row only)
}

// scanOpen is the preview; ID 0 is the empty one.
type scanOpen struct {
	ID                     int64
	Title, Severity, Score string
	Source, Ref, RefURL    string
	Tpl                    scanTplView
	Texts                  []scanText
	Assets                 []finding.Asset
	Total, Shown           string // "1,932"; "200" when the list is cut
	NotSeen                *scanNotSeen
}

// scanTplView is the preview's template line: what the issue's draft starts
// from, and the severity it gets.
type scanTplView struct {
	URL      string // where a choice goes ("" = the engagement is archived)
	Options  []option
	Severity string
}

// scanNotSeen are the assets of a retest's finding that its files do not have
// (nil in a scanOpen: the issue is not of such a finding).
type scanNotSeen struct {
	Assets       []finding.Asset
	Total, Shown string // as in scanOpen
}

type scanText struct {
	Name string
	HTML template.HTML
}

type scanImportRow struct {
	When                                 template.HTML
	By, File, Tool                       string
	Issues, NewIssues, Assets, NewAssets string
	RemoveURL                            string // "" = it cannot be removed, or not by this account
}

// scanActs are the bar's actions by an issue's state. Beside them, a taken one
// has add when assets came since.
var scanActs = map[string]string{"new": "drafts skip one lead", "skipped": "drafts unskip one lead"}

func scanSource(is store.ScanIssue) string { return scanTool(is.Tool) + " " + is.Key }

// scanTool is a tool as the page names it: one of a SARIF file has the name the
// file gives it.
func scanTool(t string) string { return cmp.Or(scanTools[t], strings.TrimPrefix(t, "sarif:")) }

// scanSevRank is a severity's place, the worst first.
func scanSevRank(sev string) int {
	if i := slices.Index(config.RatingSeverities, sev); i >= 0 {
		return i
	}
	return len(config.RatingSeverities)
}

// scansFor is the list of eng for u in the view q and, but for a Load more, the
// open issue. run is the pick it answers (nil = none): the issues that were
// left stay in the list, also one that another took meanwhile.
func (s *Server) scansFor(eng string, u config.User, q scanQuery, run *scanRun) (scansView, error) {
	base := "/e/" + eng + "/scans"
	v := scansView{URL: base, ImportURL: base + "/import", PickURL: withQuery(base+"/pick", q.values()), Run: run, ReadOnly: s.Store.Archived(eng), Max: scanner.MaxFile,
		Sev: q.Sev, State: q.State, Q: q.Q, Offset: q.Offset,
		Sevs: []option{{Value: "high", Label: "High and up"}, {Value: "medium", Label: "Medium and up"}, {Label: "Low and up"}, {Value: "all", Label: "All severities"}}}
	all, err := s.Store.ScanIssues(eng, u)
	if err != nil {
		return v, err
	}
	counts := map[string]int{}
	text := strings.ToLower(q.Q)
	var list []store.ScanIssue
	left := map[int64]string{}
	if run != nil {
		left = run.Skipped
	}
	extra := map[int64]bool{} // left by the pick and not in the view any more
	for _, is := range all {
		if left[is.ID] != "" {
			list = append(list, is)
			extra[is.ID] = true
		}
		if scanSevRank(is.Severity) > scanSevs[q.Sev] {
			continue
		}
		state := "taken"
		switch is.State {
		case "new":
			state = ""
		case "skipped":
			state = "skipped"
		}
		counts[state]++
		counts["all"]++
		if q.State != "all" && q.State != state {
			continue
		}
		if text == "" || strings.Contains(strings.ToLower(is.Title), text) || strings.Contains(strings.ToLower(is.Key), text) {
			if extra[is.ID] {
				delete(extra, is.ID)
			} else {
				list = append(list, is)
			}
		}
	}
	slices.SortFunc(list, func(a, b store.ScanIssue) int {
		return cmp.Or(cmp.Compare(scanSevRank(a.Severity), scanSevRank(b.Severity)), cmp.Compare(b.Assets, a.Assets),
			strings.Compare(a.Title, b.Title), cmp.Compare(a.ID, b.ID))
	})
	for _, st := range scanStates {
		fq := scanQuery{State: st, Sev: q.Sev, Q: q.Q} // no issue is open then
		v.Filters = append(v.Filters, link{Key: st, Label: scanLabels[st], Count: counts[st], Active: st == q.State, URL: fq.url(eng, 0), Keys: filterKey(len(v.Filters))})
	}
	off := min(q.Offset, len(list))
	// the rows are counted without the extra ones: the next request's list does
	// not have them
	end, upto := off, off
	for ; end < len(list) && (extra[list[end].ID] || upto < off+max(s.pageSize, q.Rows)); end++ {
		if !extra[list[end].ID] {
			upto++
		}
	}
	for i, is := range list[off:end] {
		id := strconv.FormatInt(is.ID, 10)
		row := scanRow{ID: is.ID, URL: q.url(eng, is.ID), OpenURL: base + "/issues/" + id, Severity: is.Severity, Title: is.Title, Source: scanSource(is),
			Assets: scanner.Thousands(is.Assets), Cur: is.ID == q.Issue, Skip: left[is.ID]}
		if !v.ReadOnly {
			row.Acts = scanActs[is.State]
			if is.Fresh > 0 {
				row.Acts = "add"
			}
		}
		if i == 0 {
			row.Upto = upto
		}
		if is.Fresh > 0 {
			row.Fresh = scanner.Thousands(is.Fresh)
		}
		row.Ref, row.RefURL = scanRef(eng, is)
		v.Rows = append(v.Rows, row)
	}
	if end < len(list) {
		mv := q.values()
		mv.Set("offset", strconv.Itoa(upto))
		if q.Issue > 0 {
			mv.Set("issue", strconv.FormatInt(q.Issue, 10))
		}
		v.MoreURL, v.MoreN = withQuery(base, mv), min(s.pageSize, len(list)-end)
	}
	if q.Offset > 0 {
		return v, nil
	}
	if q.Issue != 0 {
		// an issue can go with its import while a page or its address has it
		// open: the list is there all the same, without a preview
		if v.Open, err = s.scanOpenOf(eng, u, q.Issue); err != nil && !errors.Is(err, store.ErrNotFound) {
			return v, err
		}
	}
	return v, nil
}

// scanRef is what became of an issue: the finding or the lead, with its page,
// or that it is skipped.
func scanRef(eng string, is store.ScanIssue) (label, url string) {
	switch is.State {
	case "finding":
		return store.LogID(is.Ref), findingURL(eng, is.Ref)
	case "lead":
		return is.Ref, boardQuery{}.url(eng, is.Ref)
	case "skipped":
		return "Skipped", ""
	}
	return is.Ref, ""
}

// scanOpenOf is the preview of an issue for u.
func (s *Server) scanOpenOf(eng string, u config.User, id int64) (scanOpen, error) {
	is, as, err := s.Store.ScanIssue(eng, id, scanAssetRows, u)
	if err != nil {
		return scanOpen{}, err
	}
	o := scanOpen{ID: is.ID, Title: is.Title, Severity: is.Severity, Score: cmp.Or(is.Score, "—"), Source: scanSource(is), Assets: as, Total: scanner.Thousands(is.Assets)}
	if len(as) < is.Assets {
		o.Shown = scanner.Thousands(len(as))
	}
	o.Ref, o.RefURL = scanRef(eng, is)
	if o.Tpl, err = s.scanTplOf(eng, is); err != nil {
		return scanOpen{}, err
	}
	missing, ok, err := s.Store.ScanNotSeen(eng, is, u)
	if err != nil {
		return scanOpen{}, err
	}
	if ok {
		o.NotSeen = &scanNotSeen{Assets: missing[:min(len(missing), scanAssetRows)], Total: scanner.Thousands(len(missing))}
		if len(missing) > scanAssetRows {
			o.NotSeen.Shown = scanner.Thousands(scanAssetRows)
		}
	}
	for _, t := range []struct{ name, text string }{
		{"Description", is.Description}, {"Solution", is.Solution}, {"Evidence", is.Evidence}, {"References", is.Refs},
	} {
		st := scanText{Name: t.name}
		if t.text != "" {
			st.HTML = s.renderMD(t.text)
		}
		o.Texts = append(o.Texts, st)
	}
	return o, nil
}

// scanTplOf is the template line of an issue of eng.
func (s *Server) scanTplOf(eng string, is store.ScanIssue) (scanTplView, error) {
	slug, sev, err := s.Store.ScanTemplate(is)
	if err != nil {
		return scanTplView{}, err
	}
	all, err := s.Store.Templates()
	if err != nil {
		return scanTplView{}, err
	}
	v := scanTplView{Severity: sev, Options: []option{{Label: "—", On: slug == ""}}}
	if !s.Store.Archived(eng) {
		v.URL = fmt.Sprintf("/e/%s/scans/issues/%d/template", eng, is.ID)
	}
	for _, t := range all {
		v.Options = append(v.Options, option{Value: t.Slug, Label: t.F.Meta.Title, On: t.Slug == slug})
	}
	return v, nil
}

// scanImports are the rows of the Imports panel as u sees them: the newest one
// has Remove for who may, but not in an archived engagement (readOnly).
func (s *Server) scanImports(eng string, u config.User, readOnly bool) ([]scanImportRow, error) {
	l, err := s.Store.ScanImports(eng, u)
	if err != nil {
		return nil, err
	}
	var out []scanImportRow
	for i, im := range l {
		row := scanImportRow{When: when(im.TS), By: im.By, File: im.File, Tool: scanTool(im.Tool),
			Issues: scanner.Thousands(im.Issues), NewIssues: scanner.Thousands(im.NewIssues), Assets: scanner.Thousands(im.Assets), NewAssets: scanner.Thousands(im.NewAssets)}
		if i == 0 && !readOnly && s.Store.CanRemoveScan(u, eng, im) {
			row.RemoveURL = fmt.Sprintf("/e/%s/scans/imports/%d/remove", eng, im.ID)
		}
		out = append(out, row)
	}
	return out, nil
}

func (s *Server) scans(w http.ResponseWriter, r *http.Request) {
	q := scanQueryOf(r.URL.Query())
	if r.Header.Get("HX-Request") == "true" {
		v, err := s.scansFor(r.PathValue("eng"), auth.UserFrom(r.Context()), q, nil)
		if err != nil {
			s.fail(w, err)
			return
		}
		tmpl := "scans"
		if q.Offset > 0 {
			tmpl = "scan_rows"
		}
		s.exec(w, "scans.html", tmpl, v)
		return
	}
	q.Offset = 0
	s.scansPage(w, r, http.StatusOK, q, "")
}

// scansPage answers the whole tab; refused is why an import, or its removal,
// was.
func (s *Server) scansPage(w http.ResponseWriter, r *http.Request, status int, q scanQuery, refused string) {
	eng, u := r.PathValue("eng"), auth.UserFrom(r.Context())
	v, err := s.scansFor(eng, u, q, nil)
	if err == nil {
		v.Imports, err = s.scanImports(eng, u, v.ReadOnly)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	p, err := s.tabPage(r, "scans")
	if err != nil {
		s.fail(w, err)
		return
	}
	if v.Error = refused; refused == "" {
		v.Done = s.flash.take(r, "scan")
	}
	p.Scans = v
	s.renderStatus(w, status, "scans.html", p)
}

// scanIssue answers the preview of one issue alone.
func (s *Server) scanIssue(w http.ResponseWriter, r *http.Request) {
	o, err := s.scanOpenOf(r.PathValue("eng"), auth.UserFrom(r.Context()), scanID(r.PathValue("id")))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "scans.html", "scan_open", o)
}

// scanTemplate gives an issue the template chosen in its preview, or none, and
// answers the template line alone.
func (s *Server) scanTemplate(w http.ResponseWriter, r *http.Request) {
	eng, id, u := r.PathValue("eng"), scanID(r.PathValue("id")), auth.UserFrom(r.Context())
	err := s.Store.LinkScanTemplate(eng, id, r.PostFormValue("template"), u)
	if errors.Is(err, store.ErrInvalidValue) {
		bulkBad(w, r, store.Refusal(err))
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if r.Header.Get("HX-Request") != "true" {
		http.Redirect(w, r, scanQuery{}.url(eng, id), http.StatusSeeOther)
		return
	}
	is, _, err := s.Store.ScanIssue(eng, id, 1, u)
	if err != nil {
		s.fail(w, err)
		return
	}
	v, err := s.scanTplOf(eng, is)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "scans.html", "scan_tpl", v)
}

// scanWait lifts the write deadline while a request changes the scan rows: it
// can wait for another's drafts, a commit an issue on a slow disk, and make as
// many of its own. answer then gives the answer a minute.
func scanWait(w http.ResponseWriter) (answer func()) {
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Time{}) // errors: not a net/http connection (tests)
	return func() { rc.SetWriteDeadline(time.Now().Add(time.Minute)) }
}

// scanPicks are the bar's actions and the store's call of each. One draft is
// all or nothing: scanOne.
var scanPicks = map[string]func(s *store.Store, eng string, ids []int64, u config.User) ([]store.ScanTaken, error){
	"drafts": (*store.Store).DraftScanIssues,
	"lead":   (*store.Store).LeadScanIssues,
	"add":    (*store.Store).AddScanAssets,
	"one":    scanOne,
	"skip": func(s *store.Store, eng string, ids []int64, _ config.User) ([]store.ScanTaken, error) {
		return s.SkipScanIssues(eng, ids, true)
	},
	"unskip": func(s *store.Store, eng string, ids []int64, _ config.User) ([]store.ScanTaken, error) {
		return s.SkipScanIssues(eng, ids, false)
	},
}

func scanOne(s *store.Store, eng string, ids []int64, u config.User) ([]store.ScanTaken, error) {
	ref, err := s.MergeScanIssues(eng, ids, u)
	if err != nil {
		return nil, err
	}
	var out []store.ScanTaken
	for i, id := range ids {
		if !slices.Contains(ids[:i], id) {
			out = append(out, store.ScanTaken{ID: id, Ref: ref.Dir})
		}
	}
	return out, nil
}

// scanPick does the bar's action with the ticked issues and answers the list
// in the view it was sent from: the filters, the issue open now, and the rows
// that were drawn less those that moved to another state.
func (s *Server) scanPick(w http.ResponseWriter, r *http.Request) {
	eng, u := r.PathValue("eng"), auth.UserFrom(r.Context())
	r.ParseForm()
	ids, act := r.PostForm["id"], r.PostForm.Get("action")
	do := scanPicks[act]
	switch {
	case s.Store.Archived(eng):
		s.fail(w, store.ErrArchived)
		return
	case do == nil:
		bulkBad(w, r, "unknown action")
		return
	case len(ids) == 0:
		bulkBad(w, r, "select at least one issue")
		return
	case act != "skip" && act != "unskip" && len(ids) > store.MaxScanPick:
		bulkBad(w, r, "select at most "+strconv.Itoa(store.MaxScanPick)+" issues")
		return
	}
	var pick []int64
	for _, id := range ids {
		pick = append(pick, scanID(id))
	}
	answer := scanWait(w)
	taken, err := do(s.Store, eng, pick, u)
	answer()
	var denied *workflow.Denied
	switch {
	case errors.Is(err, store.ErrInvalidValue):
		bulkBad(w, r, store.Refusal(err))
		return
	case errors.As(err, &denied) && act == "one": // a toast: the ticks stay
		bulkBad(w, r, denied.Reason)
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	run := &scanRun{Skipped: map[int64]string{}}
	for _, t := range taken {
		if t.Err != nil {
			run.Skipped[t.ID] = s.bulkSkip(t.Err)
		} else {
			run.Moved++
		}
	}
	view := r.URL.Query()
	view.Set("issue", r.PostForm.Get("issue"))
	q := scanQueryOf(view)
	for _, n := range r.PostForm["rows"] {
		if n, err := strconv.Atoi(n); err == nil {
			q.Rows = min(max(q.Rows, n), scanRowsMax)
		}
	}
	if q.State != "all" && act != "add" {
		q.Rows -= run.Moved
	}
	if r.Header.Get("HX-Request") != "true" {
		http.Redirect(w, r, q.url(eng, q.Issue), http.StatusSeeOther)
		return
	}
	v, err := s.scansFor(eng, u, q, run)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "scans.html", "scans", v)
}

// scanRemove takes back the newest import. One that is not the newest any more
// answers the page with the reason.
func (s *Server) scanRemove(w http.ResponseWriter, r *http.Request) {
	eng, id, u := r.PathValue("eng"), scanID(r.PathValue("id")), auth.UserFrom(r.Context())
	name := ""
	l, err := s.Store.ScanImports(eng, u) // for the name: its row is gone afterwards
	for _, im := range l {
		if im.ID == id {
			name = im.File
		}
	}
	if err == nil {
		answer := scanWait(w)
		err = s.Store.RemoveScan(eng, id, u)
		answer()
	}
	switch {
	case errors.Is(err, store.ErrScanNotNewest):
		s.scansPage(w, r, http.StatusConflict, scanQuery{}, err.Error())
	case err != nil:
		s.fail(w, err)
	default:
		s.flash.put(r, "scan", name+" removed")
		http.Redirect(w, r, "/e/"+eng+"/scans", http.StatusSeeOther)
	}
}

// defaultUploadMax is how long an import's upload may take in all: one byte a
// minute would hold one of its few places for ever.
const defaultUploadMax = time.Hour

func (s *Server) uploadMaxTime() time.Duration {
	if s.uploadMax > 0 {
		return s.uploadMax
	}
	return defaultUploadMax
}

// scanRefused is the answer to a file that is refused, in words for the
// person who sent it (0 = err is none of these).
func scanRefused(err error) (status int, msg string) {
	var bad *scanner.Error
	var big *http.MaxBytesError
	switch {
	case errors.Is(err, scanner.ErrTooLarge), errors.As(err, &big):
		return http.StatusRequestEntityTooLarge, scanner.ErrTooLarge.Msg
	case errors.As(err, &bad):
		return http.StatusBadRequest, bad.Msg
	case errors.Is(err, store.ErrScanBusy):
		return http.StatusServiceUnavailable, err.Error()
	case errors.Is(err, errNoFile):
		return http.StatusBadRequest, "choose a file"
	}
	return 0, ""
}

// importedLine says what an import brought.
func importedLine(im store.ScanImport) string {
	of := func(n int, what string) string {
		if n != 1 {
			what += "s"
		}
		return scanner.Thousands(n) + " " + what
	}
	return of(im.Issues, "issue") + ", " + scanner.Thousands(im.NewIssues) + " new · " + of(im.Assets, "asset") + ", " + scanner.Thousands(im.NewAssets) + " new"
}

// scanImport reads an uploaded scanner's file as it comes in: no temporary
// file. A refused one answers the page with the reason. The account is read
// again once the file is there.
func (s *Server) scanImport(w http.ResponseWriter, r *http.Request) {
	eng, u := r.PathValue("eng"), auth.UserFrom(r.Context())
	name, body, err := s.filePart(w, r, scanner.MaxFile+64<<10, s.uploadMaxTime()) // room for the form
	var im store.ScanImport
	if err == nil {
		im, err = s.Store.ImportScan(r.Context(), eng, name, body, u, func() (config.User, error) { return s.still(r, eng) })
	}
	s.dropBody(w, r)
	if status, msg := scanRefused(err); status != 0 {
		s.scansPage(w, r, status, scanQuery{}, msg)
		return
	}
	var broken bodyError
	switch {
	case err == nil:
		s.flash.put(r, "scan", importedLine(im))
		var q scanQuery
		if im.Tool == "nmap" { // Info issues only, which the list leaves out at first
			q.Sev = "all"
		}
		http.Redirect(w, r, q.url(eng, 0), http.StatusSeeOther)
	case errors.As(err, &broken), errors.Is(err, context.Canceled):
		// the connection ended or a deadline passed: nobody reads this
		http.Error(w, "the request could not be read", http.StatusBadRequest)
	case !signedOut(w, err):
		s.fail(w, err)
	}
}
