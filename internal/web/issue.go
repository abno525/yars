package web

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// An issue gives an engagement's report a version and keeps its file
// (store.AddIssue). It is made as any PDF is, by a job in the background
// (export_job.go), whose slot gives the file too.

// errReportChanged: the file that was made is no longer the report.
const errReportChanged = jobRefusal("the report changed while the PDF was made; issue again")

// issueForm is the Issue page: the versions to choose from, the line on what
// changed as it was typed, the commit the report is at now, and the document
// control of the versions there are ("" for none).
type issueForm struct {
	Versions       []option
	Change, Commit string
	Control        template.HTML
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
	Version, Status, By, Change, Commit, URL, RemoveURL string
	Date                                                template.HTML
	Findings                                            int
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

// issuedPanel is the Issued panel of eng as u sees it: a director takes the
// newest version back, unless the engagement is archived.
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
	for i, r := range is {
		row := issuedRow{Version: r.Version, Status: r.Status, By: r.By, Change: r.Note, Commit: r.Commit, Date: day(r.TS),
			URL: "/e/" + eng + "/export/issued/" + r.Version, Findings: len(issuedFindings(r))}
		if i == 0 && canManage(u) && !archived {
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

// lastIssued is the newest version of is ("" for none).
func lastIssued(is []db.ReportIssue) string {
	if len(is) == 0 {
		return ""
	}
	return is[0].Version
}

// issueBase is the page data of a request to issue the findings in form, and
// those findings; ok false: answered. Who may not issue is refused here: the
// store would refuse only once the PDF is made. What cannot be issued is the
// Export page with its alert.
func (s *Server) issueBase(w http.ResponseWriter, r *http.Request, form url.Values) (p *page, refs []store.FindingRef, ok bool) {
	if !canManage(auth.UserFrom(r.Context())) {
		http.Error(w, "only a director can issue a report", http.StatusForbidden)
		return nil, nil, false
	}
	p, err := s.exportPage(r, form)
	if err != nil {
		s.fail(w, err)
		return nil, nil, false
	}
	status := http.StatusBadRequest
	if p.Eng.Archived {
		status = http.StatusForbidden
	}
	if p.Error = s.noIssue(p.Eng); p.Error == "" {
		refs, p.Error = s.picked(p.Eng.ID, form["finding"], nil)
	}
	if p.Error != "" {
		s.renderStatus(w, status, "export.html", p)
		return nil, nil, false
	}
	return p, refs, true
}

// renderIssue answers the Issue page for refs: the versions that can follow
// now, chosen by status (draft or final), and change in its field.
func (s *Server) renderIssue(w http.ResponseWriter, p *page, refs []store.FindingRef, code int, status, change string) {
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
	draft, final := store.NextIssue(lastIssued(is))
	for _, o := range [][2]string{{draft, store.IssueDraft}, {final, store.IssueFinal}} {
		if o[0] != "" { // nothing follows a version that is none
			v := o[0] + " " + o[1]
			f.Versions = append(f.Versions, option{Value: v, Label: v, On: o[1] == status})
		}
	}
	if len(is) > 0 {
		f.Control = template.HTML(export.ControlTable(controlRows(is))) // every value escaped
	}
	p.ExportV.Issue, p.ExportV.Picked = f, dirsOf(refs)
	s.renderStatus(w, code, "issue.html", p)
}

func (s *Server) issuePage(w http.ResponseWriter, r *http.Request) {
	if p, refs, ok := s.issueBase(w, r, r.URL.Query()); ok {
		s.renderIssue(w, p, refs, http.StatusOK, "", "")
	}
}

// issuePress starts the job that issues the version chosen. The page may be
// older than the versions there are: it is drawn again then, with those that
// can follow now and what was typed.
func (s *Server) issuePress(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	p, refs, ok := s.issueBase(w, r, r.PostForm)
	if !ok {
		return
	}
	// after a final version a draft and a final have the same number
	v, status, _ := strings.Cut(r.PostForm.Get("version"), " ")
	fail := func(code int, msg string) {
		p.Error = msg
		s.renderIssue(w, p, refs, code, status, r.PostForm.Get("change"))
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
	name := v + " " + status
	s.queueJob(w, r, p, "Report "+name, "download:issue "+name, fail, s.issueJob(p.User, p.Eng.ID, dirsOf(refs), v, status, note))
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
		sendFile(w, export.Result{Data: b, Filename: row.Filename, ContentType: "application/pdf"})
	}
}

// issuedRemove takes the newest version back. The store refuses who may not
// and a version that is not the newest.
func (s *Server) issuedRemove(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	eng := r.PathValue("eng")
	err := s.Store.RemoveIssue(eng, r.PathValue("version"), auth.UserFrom(r.Context()))
	code := http.StatusConflict
	switch {
	case err == nil:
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

// issueJob makes the PDF of version v of the findings in dirs and keeps it,
// as issued by u; note is the line on what changed. A report can change while
// the job waits and while pandoc runs: the job reads it when it leaves the
// queue, and issues nothing when the report is another one at the end. What
// refuses it before the PDF is made is not recorded, nor is an issue that the
// server's stop cut off, as for a PDF (pdfJob).
func (s *Server) issueJob(u config.User, engID string, dirs []string, v, status, note string) func(context.Context) (export.Result, error) {
	return func(ctx context.Context) (export.Result, error) {
		var none export.Result
		d := s.Store.DB()
		if d == nil {
			return none, store.ErrNoDB
		}
		if s.Export == nil {
			return none, errors.New("exporting is not set up on this server")
		}
		note, err := store.IssueNote(note)
		if err != nil {
			return none, err
		}
		er, err := s.Store.EngRepo(engID)
		if err != nil {
			return none, err
		}
		// the commit first, then the text: a change in between is then after
		// the commit, where changedSince sees it. The other way round the row
		// would name a commit that has a text the file does not
		head, err := er.Head()
		if err != nil {
			return none, err
		}
		eng, err := s.Store.Engagement(engID)
		if err != nil {
			return none, err
		}
		if eng.Archived {
			return none, store.ErrArchived
		}
		refs, msg := s.picked(engID, dirs, nil)
		if msg != "" {
			return none, jobRefusal(msg)
		}
		in := s.exportInput(eng, refs)
		// a section that cannot be read is left out of a download, with a line
		// in the log: what is sent as the report must not lack it
		for _, name := range in.Cfg.ReportSections {
			if !slices.ContainsFunc(in.Report, func(rt export.ReportText) bool { return rt.Name == name }) {
				return none, jobRefusal("the report section " + name + " cannot be read")
			}
		}
		is, err := d.Issues(engID)
		if err != nil {
			return none, err
		}
		if err := store.CheckNextIssue(is, v, status); err != nil {
			return none, err
		}
		// one time for the row and for the table in the file
		at := time.Now()
		this := db.ReportIssue{Version: v, Status: status, TS: at.UTC().Format(time.RFC3339), By: u.Username, Note: note}
		in.Issue = &export.Issue{Version: v, Status: status, Rows: controlRows(append([]db.ReportIssue{this}, is...))}

		res, err := s.Export.Run(ctx, export.Exporter{ID: "pdf", Name: "pdf", Type: "pandoc", Format: "pdf"}, in)
		if err == nil {
			res.Filename = issueFilename(engID, v, status)
			err = s.stillPicked(engID, dirs, refs)
		}
		if err == nil {
			_, err = s.Store.AddIssue(store.NewIssue{Eng: engID, Version: v, Status: status, Note: note, Commit: head, Filename: res.Filename,
				Findings: idsOf(refs), Data: res.Data, At: at, After: lastIssued(is), Fresh: func() error {
					changed, err := changedSince(er, head, dirs)
					if err != nil {
						s.log().Error("issue: the commits made meanwhile are not read", "eng", engID, "version", v, "err", err)
					}
					if changed || err != nil {
						return errReportChanged
					}
					return nil
				}}, u)
		}
		if err != nil && stopping(ctx) {
			return none, errStopping
		}
		dest := "download:issue " + v + " " + status
		if err != nil { // Activity shows the destination alone
			dest += ", failed"
		}
		s.record(u, engID, dest, refs, err, nil, at)
		if err != nil {
			return none, err
		}
		return res, nil
	}
}

// issueFilename is the name of an issued version's download.
func issueFilename(engID, v, status string) string {
	if status == store.IssueFinal {
		return engID + "-" + v + ".pdf"
	}
	return engID + "-" + v + "-" + status + ".pdf"
}

// idsOf is the IDs of refs.
func idsOf(refs []store.FindingRef) []string {
	ids := make([]string, len(refs))
	for i, ref := range refs {
		ids[i] = ref.F.Meta.ID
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

// stillPicked refuses an issue when the findings in dirs, read before its PDF
// was made as refs, may not leave any more or have another retest result.
// Both are in the database only: no commit shows them (changedSince).
func (s *Server) stillPicked(engID string, dirs []string, refs []store.FindingRef) error {
	now, msg := s.picked(engID, dirs, nil)
	if msg != "" {
		return jobRefusal(msg)
	}
	if !slices.EqualFunc(now, refs, func(a, b store.FindingRef) bool { return resultOf(a) == resultOf(b) }) {
		return errReportChanged
	}
	return nil
}

// resultOf is a finding's retest result ("" for none).
func resultOf(ref store.FindingRef) string {
	if rt := ref.F.Meta.Retest; rt != nil {
		return rt.Result
	}
	return ""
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
