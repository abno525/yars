package web

import (
	"cmp"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	scanner "github.com/abno525/yars/internal/scan"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// deleteView is the page that deletes an archived engagement: what goes with
// it, and the field for its ID. A row with nothing is "".
type deleteView struct {
	At                                   string        // the archive time the form carries (EngMeta's ArchivedAt)
	Archived                             template.HTML // its day
	By                                   string
	Findings, Files, Scans, Issued, Sent string
	Retests                              purgeHolders // they stay
	Typed, Error                         string
}

// issuedShown is how many issued versions the page names.
const issuedShown = 5

// deleteDenied answers who may not delete an engagement.
func (s *Server) deleteDenied(w http.ResponseWriter, r *http.Request) bool {
	if canManage(auth.UserFrom(r.Context())) {
		return false
	}
	s.fail(w, &workflow.Denied{Reason: "only a director can delete an engagement"})
	return true
}

// archiveFirst answers a deletion of an engagement that is not archived.
func archiveFirst(w http.ResponseWriter) {
	http.Error(w, "Archive the engagement first", http.StatusForbidden)
}

func (s *Server) deletePage(w http.ResponseWriter, r *http.Request) {
	if !s.deleteDenied(w, r) {
		s.renderDelete(w, r, http.StatusOK, "", "")
	}
}

// renderDelete draws the page as the engagement is now, with what was typed
// and why it was refused.
func (s *Server) renderDelete(w http.ResponseWriter, r *http.Request, status int, typed, errMsg string) {
	w.Header().Set("Cache-Control", "no-store") // the time of the archive is in it
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	m, err := s.Store.EngMeta(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !m.Archived {
		archiveFirst(w)
		return
	}
	if p.Delete, err = s.deleteFor(p.Eng.ID, p.User); err != nil {
		s.fail(w, err)
		return
	}
	d := &p.Delete
	d.At, d.Archived, d.By, d.Typed, d.Error = m.ArchivedAt, day(m.ArchivedAt), m.ArchivedBy, typed, errMsg
	p.TabTitle = "Delete " + p.Eng.Name
	s.renderStatus(w, status, "delete_engagement.html", p)
}

// deleteFor is what a deletion of eng by u takes, and the retests it leaves.
func (s *Server) deleteFor(eng string, u config.User) (v deleteView, err error) {
	h, err := s.Store.Holdings(eng)
	if err != nil {
		return v, err
	}
	var parts []string
	unread := h.Findings
	for _, st := range s.flow().ShownAll() {
		if n := h.Shown[st]; n > 0 {
			parts = append(parts, workflow.StatusTitle(st)+" "+strconv.Itoa(n))
			unread -= n
		}
	}
	if unread > 0 {
		parts = append(parts, "Unreadable "+strconv.Itoa(unread))
	}
	v.Findings = strings.Join(parts, " · ")
	if h.Attachments > 0 {
		v.Files = strconv.Itoa(h.Attachments) + " · " + size(h.Bytes)
	}

	scans, err := s.Store.ScanIssues(eng, u)
	if err != nil {
		return v, err
	}
	if n := len(scans); n > 0 {
		v.Scans = scanner.Thousands(n)
	}

	is, err := s.Store.DB().Issues(eng)
	if err != nil {
		return v, err
	}
	parts = nil
	for _, i := range is[:min(len(is), issuedShown)] {
		parts = append(parts, i.Version)
	}
	v.Issued = strings.Join(parts, " · ")
	if more := len(is) - issuedShown; more > 0 {
		v.Issued += fmt.Sprintf(" and %d more", more)
	}

	sent, err := s.Store.DB().SentCounts(eng)
	if err != nil {
		return v, err
	}
	parts = nil
	for _, n := range sent {
		parts = append(parts, n.Destination+" "+strconv.Itoa(n.Findings))
	}
	v.Sent = strings.Join(parts, " · ")

	rts, err := s.Store.DirectRetests(eng)
	for _, e := range rts {
		v.Retests = append(v.Retests, purgeHolder{cmp.Or(e.Name, e.ID), "/e/" + e.ID})
	}
	return v, err
}

// deletePost deletes the engagement once its ID is typed. The store asks for
// the account again under the engagement's lock, which a push can hold for
// minutes, and compares the time of the archive the page showed.
func (s *Server) deletePost(w http.ResponseWriter, r *http.Request) {
	if s.deleteDenied(w, r) {
		return
	}
	// the wait and the count of a large engagement outlast the write timeout
	clearDeadlines(w)
	eng, typed := r.PathValue("eng"), strings.TrimSpace(r.PostFormValue("confirm"))
	if typed != eng {
		s.renderDelete(w, r, http.StatusBadRequest, typed, "The ID does not match")
		return
	}
	err := s.Store.DeleteEngagement(eng, r.PostFormValue("archived"), func() (config.User, error) { return s.still(r, eng) })
	switch {
	case err == nil:
		http.Redirect(w, r, "/engagements?show=deleted", http.StatusSeeOther)
	case errors.Is(err, store.ErrNotArchived):
		archiveFirst(w)
	case errors.Is(err, store.ErrArchivedAgain):
		s.renderDelete(w, r, http.StatusConflict, typed, "Archived again since the page was opened")
	case !signedOut(w, err):
		s.fail(w, err)
	}
}
