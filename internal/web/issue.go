package web

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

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
		after := ""
		if len(is) > 0 {
			after = is[0].Version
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
				Findings: idsOf(refs), Data: res.Data, At: at, After: after, Fresh: func() error {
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
