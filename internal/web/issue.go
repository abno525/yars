package web

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// An issue gives an engagement's report a version and keeps its file
// (store.AddIssue), a PDF or a Word file. It is made as any report is, by a job
// in the background (export_job.go), whose slot gives the file too.

// notDirector is why an account may not issue.
const notDirector = "only a director or a lead of this engagement can issue a report"

// noTeam is why a report whose testers are not known is not issued.
const noTeam = "the team cannot be read"

// noCoverage is why a report that would lack its test coverage is not issued.
const noCoverage = "the test coverage cannot be read"

// errIssueBusy: the engagement's lock was not free in time.
var errIssueBusy = errors.New("the engagement is busy; issue again")

// issueFormats are the formats of an issued version: each is pandoc's name for
// it and the extension of its file.
var issueFormats = []option{{Value: "pdf", Label: "PDF"}, {Value: "docx", Label: "Word"}}

// issueForm is the Issue page: the versions and the formats to choose from, the
// line on what changed as it was typed, the commit the report is at now, and
// the document control of the versions there are ("" for none).
type issueForm struct {
	Versions, Formats []option
	Change, Commit    string
	Control           template.HTML
}

// issuedView is the Issued panel of the Export page. OOB: it is sent beside
// the job's slot (exportJob).
type issuedView struct {
	Rows []issuedRow
	OOB  bool
}

// issuedRow is an issued version in the panel. RemoveURL is "" where Remove
// leaves its slot.
type issuedRow struct {
	Version, Status, Format, By, Change, Commit, URL, RemoveURL string
	Date                                                        template.HTML
	Findings                                                    int
}

func (s *Server) routesIssue(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/export/issue", s.issuePage)
	mux.HandleFunc("POST /e/{eng}/export/issue", s.issuePress)
	mux.HandleFunc("GET /e/{eng}/export/issued/{version}", s.issuedFile)
	mux.HandleFunc("POST /e/{eng}/export/issued/{version}/remove", s.issuedRemove)
}

// noIssue is why no report of eng can be issued now ("" when one can).
func (s *Server) noIssue(eng store.Engagement) string {
	switch {
	case eng.Archived:
		return store.ErrArchived.Error()
	case s.Store.DB() == nil:
		return store.ErrNoDB.Error()
	case s.Export == nil || s.Export.PandocPath == "":
		return "pandoc is not installed on the server"
	}
	return ""
}

// issuedPanel is the Issued panel of eng as u sees it: a director or a lead of
// eng takes the newest version back, unless the engagement is archived.
func (s *Server) issuedPanel(u config.User, eng string, archived bool) (issuedView, error) {
	var v issuedView
	d := s.Store.DB()
	if d == nil {
		return v, nil
	}
	is, err := d.Issues(eng)
	if err != nil {
		return v, err
	}
	manages := canManage(s.Store.In(u, eng))
	for i, r := range is {
		row := issuedRow{Version: r.Version, Status: r.Status, Format: issueFormatLabel(strings.TrimPrefix(path.Ext(r.Filename), ".")), By: r.By, Change: r.Note, Commit: r.Commit, Date: day(r.TS),
			URL: "/e/" + eng + "/export/issued/" + r.Version, Findings: len(issuedFindings(r))}
		if i == 0 && manages && !archived {
			row.RemoveURL = row.URL + "/remove"
		}
		v.Rows = append(v.Rows, row)
	}
	return v, nil
}

// issuedFindings is the IDs of the findings in an issued version.
func issuedFindings(r db.ReportIssue) []string {
	var ids []string
	json.Unmarshal([]byte(r.Findings), &ids)
	return ids
}

// issueBase is the page data of a request to issue what is ticked in form, and
// the folders of that; ok false: answered. Who may not issue is
// refused here: the store would refuse only once the file is made. What cannot
// be issued is the Export page with its alert, but a press gets the Issue page
// again, with what was typed and ticked.
func (s *Server) issueBase(w http.ResponseWriter, r *http.Request, form url.Values) (p *page, t ticks, ok bool) {
	if !canManage(s.in(r, r.PathValue("eng"))) {
		http.Error(w, notDirector, http.StatusForbidden)
		return nil, ticks{}, false
	}
	p, err := s.exportPage(r, form)
	if err != nil {
		s.fail(w, err)
		return nil, ticks{}, false
	}
	status := http.StatusBadRequest
	if p.Eng.Archived {
		status = http.StatusForbidden
	}
	var refs, wd []store.FindingRef
	if p.Error = s.noIssue(p.Eng); p.Error == "" {
		refs, wd, p.Error = s.pickedReport(p.Eng.ID, ticksOf(form))
	}
	switch {
	case p.Error == "":
		return p, ticks{dirsOf(refs), dirsOf(wd)}, true
	case r.Method == http.MethodPost && s.Store.DB() != nil:
		_, kind := issueChoice(form)
		s.renderIssue(w, p, ticksOf(form), status, kind, form.Get("change"), form.Get("format"))
	default:
		s.renderStatus(w, status, "export.html", p)
	}
	return nil, ticks{}, false
}

// issueChoice is the version chosen on the Issue page and its status: after a
// final version a draft and a final have the same number.
func issueChoice(form url.Values) (version, status string) {
	version, status, _ = strings.Cut(form.Get("version"), " ")
	return version, status
}

// issueFormat is the format chosen on the Issue page; a page from before the
// choice sends none: a PDF. ok false: it is none of issueFormats.
func issueFormat(form url.Values) (format string, ok bool) {
	if format = form.Get("format"); format == "" {
		return "pdf", true
	}
	return format, slices.ContainsFunc(issueFormats, func(o option) bool { return o.Value == format })
}

// renderIssue answers the Issue page for what is in t: the versions that can
// follow now, chosen by status (draft or final), the formats with format
// chosen, and change in its field.
func (s *Server) renderIssue(w http.ResponseWriter, p *page, t ticks, code int, status, change, format string) {
	is, err := s.Store.DB().Issues(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	er, err := s.Store.EngRepo(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	f := issueForm{Change: change}
	if f.Commit, err = er.Head(); err != nil {
		s.fail(w, err)
		return
	}
	draft, final := store.NextIssue(store.NewestIssue(is).Version)
	for _, o := range [][2]string{{draft, store.IssueDraft}, {final, store.IssueFinal}} {
		if o[0] != "" { // nothing follows a version that is none
			v := o[0] + " " + o[1]
			f.Versions = append(f.Versions, option{Value: v, Label: v, On: o[1] == status})
		}
	}
	for _, o := range issueFormats {
		o.On = o.Value == format
		f.Formats = append(f.Formats, o)
	}
	if len(is) > 0 {
		f.Control = template.HTML(export.ControlTable(controlRows(is))) // every value escaped
	}
	p.ExportV.Issue, p.ExportV.Picked = f, t
	s.renderStatus(w, code, "issue.html", p)
}

func (s *Server) issuePage(w http.ResponseWriter, r *http.Request) {
	if p, t, ok := s.issueBase(w, r, r.URL.Query()); ok {
		s.renderIssue(w, p, t, http.StatusOK, "", "", "")
	}
}

// issuePress starts the job that issues the version chosen. The page may be
// older than the versions there are: it is drawn again then, with those that
// can follow now and what was typed.
func (s *Server) issuePress(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	p, t, ok := s.issueBase(w, r, r.PostForm)
	if !ok {
		return
	}
	v, status := issueChoice(r.PostForm)
	fail := func(code int, msg string) {
		p.Error = msg
		s.renderIssue(w, p, t, code, status, r.PostForm.Get("change"), r.PostForm.Get("format"))
	}
	format, ok := issueFormat(r.PostForm)
	if !ok {
		fail(http.StatusBadRequest, "unknown format")
		return
	}
	is, err := s.Store.DB().Issues(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := store.CheckNextIssue(is, v, status); errors.Is(err, store.ErrIssueTaken) {
		fail(http.StatusConflict, "version "+v+" is issued already")
		return
	} else if err != nil {
		fail(http.StatusConflict, err.Error())
		return
	}
	note, err := store.IssueNote(r.PostForm.Get("change"))
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	name := "Report " + v + " " + status
	if format != "pdf" {
		name += " · " + issueFormatLabel(format)
	}
	s.queueJob(w, r, p, jobWork{name: name, dest: issueDest(v, status, format), pdf: format == "pdf", build: s.issueJob(p.User, p.Eng.ID, t, v, status, note, format)}, fail)
}

// issueFormatLabel is how the pages name a format of issueFormats ("—" for
// another: a row can come from an uploaded backup).
func issueFormatLabel(format string) string {
	for _, o := range issueFormats {
		if o.Value == format {
			return o.Label
		}
	}
	return "—"
}

// issueDest is the destination of an issue in the history and the log. That of
// a PDF names no format, as it was before there was a choice.
func issueDest(v, status, format string) string {
	dest := "download:issue " + v + " " + status
	if format != "pdf" {
		dest += " " + format
	}
	return dest
}

// issuedFile gives an issued version's file, as it was issued, to the team.
func (s *Server) issuedFile(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	row, b, err := s.Store.IssueFile(eng, r.PathValue("version"))
	switch {
	case errors.Is(err, store.ErrInvalidValue): // no version at all
		http.NotFound(w, r)
	case errors.Is(err, store.ErrIssueChanged):
		s.log().Error("an issued report is not the file that was issued", "eng", eng, "version", row.Version)
		http.Error(w, err.Error(), http.StatusConflict)
	case err != nil:
		s.fail(w, err)
	default:
		s.liftDeadline(w) // up to 100 MB
		sendFile(w, export.Result{Data: b, Filename: row.Filename, ContentType: export.ContentTypeOf(row.Filename)})
	}
}

// issuedRemove takes the newest version back. The store refuses who may not
// and a version that is not the newest.
func (s *Server) issuedRemove(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	eng, v := r.PathValue("eng"), r.PathValue("version")
	err := s.Store.RemoveIssue(eng, v, auth.UserFrom(r.Context()))
	code := http.StatusConflict
	switch {
	case err == nil:
		s.exports.dropIssued(eng, v) // its file may still wait in a slot
		http.Redirect(w, r, "/e/"+eng+"/export#issued", http.StatusSeeOther)
		return
	case errors.Is(err, store.ErrInvalidValue): // no version at all
		http.NotFound(w, r)
		return
	case errors.Is(err, store.ErrArchived):
		code = http.StatusForbidden
	case !errors.Is(err, store.ErrIssueNotNewest):
		s.fail(w, err)
		return
	}
	p, perr := s.exportPage(r, r.PostForm)
	if perr != nil {
		s.fail(w, perr)
		return
	}
	p.Error = err.Error()
	s.renderStatus(w, code, "export.html", p)
}

// issueRead is what an issue is made from, as it was at one moment
// (readIssue).
type issueRead struct {
	repo *gitrepo.Repo
	head string // the commit the text is from
	refs []store.FindingRef
	wd   []store.FindingRef // the withdrawn ones it lists
	in   export.Input
	is   []db.ReportIssue // the versions before it
}

// readIssue reads what version v of the report of t is made from. It
// holds the engagement's lock: a save writes its file first and puts it back
// when the commit fails, and no report is issued with a text that no commit
// has. What it refuses has no file yet.
func (s *Server) readIssue(ctx context.Context, engID string, t ticks, v, status string) (issueRead, error) {
	var none, rd issueRead
	unlock, err := s.Store.LockEngagementContext(ctx, engID)
	if err != nil {
		return none, err
	}
	defer unlock()
	if rd.repo, err = s.Store.EngRepo(engID); err != nil {
		return none, err
	}
	if rd.head, err = rd.repo.Head(); err != nil {
		return none, err
	}
	eng, err := s.Store.Engagement(engID)
	if err != nil {
		return none, err
	}
	if eng.Archived {
		return none, store.ErrArchived
	}
	refs, wd, msg := s.pickedReport(engID, t)
	if msg != "" {
		return none, jobRefusal(msg)
	}
	rd.refs, rd.wd, rd.in = refs, wd, s.exportInput(eng, refs, wd)
	// a section that cannot be read is left out of a download, with a line in
	// the log: what is sent as the report must not lack it
	for _, name := range rd.in.Cfg.ReportSections {
		if !slices.ContainsFunc(rd.in.Report, func(rt export.ReportText) bool { return rt.Name == name }) {
			return none, jobRefusal("the report section " + name + " cannot be read")
		}
	}
	if rd.in.OrderErr != nil { // nor be in another order than the team's
		return none, jobRefusal("the order of the findings cannot be read")
	}
	if rd.in.ScopeErr != nil { // nor lack its targets
		return none, jobRefusal("the targets cannot be read")
	}
	if rd.in.CoverageErr != nil { // nor its test coverage
		return none, jobRefusal(noCoverage)
	}
	if rd.in.Testers, err = s.testersOf(eng); err != nil { // nor name other people
		return none, jobRefusal(noTeam)
	}
	if rd.is, err = s.Store.DB().Issues(engID); err != nil {
		return none, err
	}
	return rd, store.CheckNextIssue(rd.is, v, status)
}

// issueJob makes the file of version v of the report of t, in format
// (issueFormats), and keeps it, as issued by u; note is the line on what
// changed. A report can change while the job waits and while pandoc runs: the
// job reads it when it leaves the queue, and issues nothing when the report is
// another one at the end, or when u may no longer issue. What refuses it before
// the file is made is not recorded, nor is an issue that the server's stop cut
// off, as for a download (downloadJob).
func (s *Server) issueJob(u config.User, engID string, t ticks, v, status, note, format string) func(context.Context) (madeFile, error) {
	return func(ctx context.Context) (madeFile, error) {
		var none madeFile
		if s.Store.DB() == nil {
			return none, store.ErrNoDB
		}
		if s.Export == nil {
			return none, errors.New("exporting is not set up on this server")
		}
		note, err := store.IssueNote(note)
		if err != nil {
			return none, err
		}
		// a purge may hold the engagement's lock for hours, and a job that waits
		// for it keeps its export workers: each wait has the time of an export
		inTime := func(f func(wait context.Context) error) error {
			wait, cancel := context.WithTimeout(ctx, s.exportLimit())
			defer cancel()
			err := f(wait)
			if errors.Is(err, context.DeadlineExceeded) {
				return errIssueBusy
			}
			return err
		}
		var rd issueRead
		if err := inTime(func(wait context.Context) (err error) {
			rd, err = s.readIssue(wait, engID, t, v, status)
			return err
		}); err != nil {
			return none, err
		}
		// a picture that cannot be read is left out of a download too, with
		// "image removed" in its place
		unread := ""
		rd.in.Attachment = s.attachments(engID, rd.refs, func(id string) { unread = id })
		rd.in.ReportAttachment = s.reportAttachments(engID, func() { unread = "the report sections" })
		// one time for the row and for the table in the file
		at := time.Now()
		this := db.ReportIssue{Version: v, Status: status, TS: at.UTC().Format(time.RFC3339), By: u.Username, Note: note}
		rd.in.Issue = &export.Issue{Version: v, Status: status, Rows: controlRows(append([]db.ReportIssue{this}, rd.is...))}

		res, err := s.Export.Run(ctx, export.Exporter{ID: format, Name: format, Type: "pandoc", Format: format}, rd.in)
		if err == nil && unread != "" {
			err = jobRefusal("a picture of " + unread + " cannot be read")
		}
		if err == nil {
			res.Filename = issueFilename(engID, v, status, format)
			err = inTime(func(wait context.Context) error {
				_, err := s.Store.AddIssue(wait, store.NewIssue{Eng: engID, Version: v, Status: status, Note: note, Commit: rd.head, Filename: res.Filename,
					Findings: idsOf(rd.in.Ordered()), Refs: rd.refs, Withdrawn: rd.wd, Data: res.Data, At: at, After: store.NewestIssue(rd.is).ID,
					Fresh: func() error { return s.stillIssues(u, engID, v, t, rd) }}, u)
				return err
			})
		}
		if errors.Is(err, store.ErrIssueReport) {
			if _, _, msg := s.pickedReport(engID, t); msg != "" { // which finding it is
				err = jobRefusal(msg)
			}
		}
		if err != nil && stopping(ctx) {
			return none, errStopping
		}
		dest := issueDest(v, status, format)
		if err != nil { // Activity shows the destination alone
			dest += ", failed"
		}
		id := s.record(u, engID, dest, rd.refs, len(rd.wd), err, nil, at)
		if err != nil {
			return none, err
		}
		return madeFile{Result: res, row: id, issued: v}, nil
	}
}

// stillIssues refuses version v when u is no director and no lead of engID any
// more, as the account and its role are now, or when a commit made since rd was
// read changed the report of t, a change of the team its testers, or a merge its
// test coverage.
func (s *Server) stillIssues(u config.User, engID, v string, t ticks, rd issueRead) error {
	if now, ok := s.Auth.Lookup(u.Username); !ok || !canManage(s.Store.In(now, engID)) {
		return jobRefusal(notDirector)
	}
	changed, err := changedSince(rd.repo, rd.head, slices.Concat(t.Findings, t.Withdrawn)) // a withdrawn one's title is in it
	if err != nil {
		s.log().Error("issue: the commits made meanwhile are not read", "eng", engID, "version", v, "err", err)
	}
	if changed || err != nil {
		return store.ErrIssueReport
	}
	// no commit shows that a finding was finished, which a report without one
	// would lack
	if len(t.Findings) == 0 {
		if _, _, msg := s.pickedReport(engID, t); msg != "" {
			return jobRefusal(msg)
		}
	}
	// nor a change of the team
	eng, err := s.Store.Engagement(engID)
	if err != nil {
		return err
	}
	testers, err := s.testersOf(eng)
	if err != nil {
		s.log().Error("issue: the testers are not read", "eng", engID, "version", v, "err", err)
		return jobRefusal(noTeam)
	}
	if testers != rd.in.Testers {
		return store.ErrIssueReport
	}
	// nor a merge of a finding that had nothing to move, whose tests have the
	// number of the other one then
	now := rd.in
	if now.Coverage, err = s.Store.ReportCoverage(engID); err != nil {
		s.log().Error("issue: the coverage is not read", "eng", engID, "version", v, "err", err)
		return jobRefusal(noCoverage)
	}
	if !slices.EqualFunc(now.CoverageRows(), rd.in.CoverageRows(), store.CoverageRow.Equal) {
		return store.ErrIssueReport
	}
	return nil
}

// issueFilename is the name of an issued version's download. Its extension is
// the format.
func issueFilename(engID, v, status, format string) string {
	if status == store.IssueFinal {
		return engID + "-" + v + "." + format
	}
	return engID + "-" + v + "-" + status + "." + format
}

// idsOf is the IDs of fs. A version keeps those of its report in the report's
// order, so that the place of one is its number there.
func idsOf(fs []*finding.Finding) []string {
	ids := make([]string, len(fs))
	for i, f := range fs {
		ids[i] = f.Meta.ID
	}
	return ids
}

// controlRows is the document control of the versions in is, which has the
// newest first: the rows are oldest first. Their dates are days in the
// server's zone, as the date on the cover.
func controlRows(is []db.ReportIssue) []export.IssueRow {
	rows := make([]export.IssueRow, 0, len(is))
	for _, r := range slices.Backward(is) {
		date := r.TS
		if at, err := time.Parse(time.RFC3339, r.TS); err == nil {
			date = at.Local().Format(time.DateOnly)
		}
		rows = append(rows, export.IssueRow{Version: r.Version, Status: r.Status, Date: date, Author: r.By, Change: r.Note})
	}
	return rows
}

// changedSince reports whether a commit after head changed what a report of
// the findings in dirs holds: one of them, a report section or
// engagement.yaml. A change that was taken back counts: the report may have
// been read in between. So does a head the history no longer has (a purge
// rewrote it), as the issue would name a commit that is gone.
func changedSince(r *gitrepo.Repo, head string, dirs []string) (bool, error) {
	if !r.InHistory(head) {
		return true, nil
	}
	now, err := r.Head()
	if err != nil || now == head {
		return false, err
	}
	// the whole difference has what a merge changed, the commits what is no
	// difference any more
	steps := [][2]string{{head, now}}
	commits, err := r.Commits(head, now)
	if err != nil {
		return false, err
	}
	for _, c := range commits {
		if len(c.Parents) == 1 {
			steps = append(steps, [2]string{c.Parents[0], c.Hash})
		}
	}
	for _, step := range steps {
		files, err := r.ChangedFiles(step[0], step[1])
		if err != nil {
			return false, err
		}
		if slices.ContainsFunc(files, func(f gitrepo.Change) bool { return inReport(f.Path, dirs) }) {
			return true, nil
		}
	}
	return false, nil
}

// inReport reports whether the file p of an engagement's repository is part
// of a report of the findings in dirs.
func inReport(p string, dirs []string) bool {
	return p == "engagement.yaml" || strings.HasPrefix(p, "report/") ||
		slices.ContainsFunc(dirs, func(dir string) bool { return strings.HasPrefix(p, "findings/"+dir+"/") })
}
