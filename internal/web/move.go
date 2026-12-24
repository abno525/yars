package web

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// moveView is the Move confirm page.
type moveView struct {
	ID, Title, URL, Back, Error string
	Off                         bool // the finding cannot move at all: no button
	Waits                       bool // a move that is not finished: its engagement and its Team are fixed
	Targets                     []moveTarget
	Parts, NotMoved             []mergePart
	Exports                     []moveExport
	Issued                      purgeHolders // the issued versions with the finding
	Authors                     []string
	Team                        bool // there are teams (not in the simple workflow)
	AddTeam                     bool // Add to the team is ticked
}

// moveExport is a page or an issue the finding became, which stays the old
// number's.
type moveExport struct{ Destination, ID, URL string }

type moveTarget struct {
	ID, Name     string
	Missing      string // the authors who are not on its team
	AI           string // On, Off
	Disabled, On bool
}

func (s *Server) routesMove(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/f/{fid}/move", s.movePage)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/move", s.movePost)
}

// canMove is whether the finding's menu has Move to: for a director, on a draft
// or a finding in verification that is no retest's copy, in an engagement that
// is not archived. What else keeps it where it is the page says.
func (s *Server) canMove(r *http.Request, ref store.FindingRef) bool {
	m := ref.F.Meta
	return canManage(auth.UserFrom(r.Context())) && s.Store.DB() != nil && !s.Store.Archived(ref.EngID) &&
		(m.Status == "draft" || m.Status == "verification") && (m.Retest == nil || m.Retest.Source == "")
}

// moveDenied answers somebody who is no director.
func (s *Server) moveDenied(w http.ResponseWriter, r *http.Request) bool {
	if canManage(auth.UserFrom(r.Context())) {
		return false
	}
	http.Error(w, "only a director can move a finding", http.StatusForbidden)
	return true
}

// renderMove draws the page with engagement to picked; errMsg is what a POST
// answered.
func (s *Server) renderMove(w http.ResponseWriter, r *http.Request, status int, to string, addTeam bool, errMsg string) {
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Finding, err = s.Store.Finding(p.Eng.ID, r.PathValue("fid")); err != nil {
		if errMsg != "" && errors.Is(err, store.ErrNotFound) { // there is no page to say it on
			http.Error(w, errMsg, http.StatusConflict)
			return
		}
		s.fail(w, err)
		return
	}
	ref, fu := p.Finding, findingURL(p.Eng.ID, p.Finding.Dir)
	m := ref.F.Meta
	v := moveView{ID: m.ID, Title: m.Title, URL: fu + "/move", Back: fu, Error: errMsg, Authors: m.Authors(), Team: !s.flow().Simple, AddTeam: addTeam}
	open, waits, err := s.Store.OpenMove(ref.EngID, ref.Dir)
	if err != nil {
		s.fail(w, err)
		return
	}
	if waits {
		v.Waits, v.AddTeam, to = true, len(open.Team) > 0, open.ToEng
		if v.Error == "" {
			v.Error = store.NotFinished(m.ID).Error()
		}
	} else if err := s.Store.MoveBlock(ref); err != nil {
		var d *workflow.Denied
		if !errors.As(err, &d) && !errors.Is(err, store.ErrArchived) {
			s.fail(w, err)
			return
		}
		v.Off = true
		if v.Error == "" {
			v.Error = err.Error()
		}
	}
	targets, err := s.Store.MoveTargets(ref)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, t := range targets {
		x := moveTarget{ID: t.ID, Name: t.Name, Missing: strings.Join(t.Missing, ", "), AI: "On", Disabled: t.Refused}
		if t.AIOff {
			x.AI = "Off"
		}
		if waits {
			x.Disabled = t.ID != to
		}
		x.On = t.ID == to && !x.Disabled
		v.Targets = append(v.Targets, x)
	}
	if err := s.moveParts(&v, ref); err != nil {
		s.fail(w, err)
		return
	}
	p.Move, p.TabTitle = v, "Move "+m.ID
	s.renderStatus(w, status, "move.html", p)
}

// moveParts fills in what goes along with ref and what stays.
func (s *Server) moveParts(v *moveView, ref store.FindingRef) error {
	m, d := ref.F.Meta, s.Store.DB()
	atts, err := s.Store.AttachmentsOf(ref)
	if err != nil {
		return err
	}
	msgs, err := s.loadChat(ref)
	if err != nil {
		return err
	}
	threads := 0
	for _, it := range chat.Timeline(msgs) {
		if it.Thread != nil && it.Thread.ByPeople() {
			threads++
		}
	}
	runs, err := d.RunCount(ref.EngID, m.ID)
	if err != nil {
		return err
	}
	dismissed, err := d.Dismissals(ref.EngID, m.ID)
	if err != nil {
		return err
	}
	v.Parts = []mergePart{{"Sections", nonEmptySections(ref.F)}, {"Affected assets", len(m.Assets)}, {"Attachments", len(atts)}, {"Comments", threads}}
	if !s.flow().Simple {
		v.NotMoved = []mergePart{{"Reviewers", len(m.Reviewers)}, {"Sign-offs", len(m.ClearedBy)}}
	}
	v.NotMoved = slices.Concat(v.NotMoved, []mergePart{{"Check runs", runs}, {"Dismissals", len(dismissed)}})
	if v.Issued, err = s.issuedWith(ref.EngID, m.ID); err != nil {
		return err
	}
	sent, err := d.ExportRemotes(ref.EngID, m.ID)
	if err != nil || len(sent) == 0 {
		return err
	}
	es, _ := s.exporters()
	for _, x := range sent {
		v.Exports = append(v.Exports, moveExport{destName(es, x.Destination), x.RemoteID, x.URL})
	}
	return nil
}

func (s *Server) movePage(w http.ResponseWriter, r *http.Request) {
	if !s.moveDenied(w, r) {
		s.renderMove(w, r, http.StatusOK, "", true, "")
	}
}

// movePost moves the finding. The store is asked even when the finding is gone:
// a move that waits for its end may have deleted it already.
func (s *Server) movePost(w http.ResponseWriter, r *http.Request) {
	if s.moveDenied(w, r) {
		return
	}
	to, addTeam := r.PostFormValue("to"), r.PostFormValue("team") != ""
	if to == "" {
		s.renderMove(w, r, http.StatusBadRequest, "", addTeam, "Pick the engagement to move to")
		return
	}
	// it waits for a push to end, and copies the evidence where the disk has no
	// links: longer than the server's write timeout allows
	clearDeadlines(w)
	ref, err := s.Store.MoveFinding(r.PathValue("eng"), r.PathValue("fid"), to, addTeam, auth.UserFrom(r.Context()))
	var d *workflow.Denied
	switch {
	case err == nil:
		http.Redirect(w, r, findingURL(ref.EngID, ref.Dir), http.StatusSeeOther)
	case errors.As(err, &d):
		s.renderMove(w, r, http.StatusBadRequest, to, addTeam, d.Reason)
	case errors.Is(err, store.ErrInvalidValue), errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrArchived):
		s.renderMove(w, r, http.StatusBadRequest, to, addTeam, err.Error())
	default:
		if at, ok := s.movedTo(r); ok { // pressed in a second tab
			http.Error(w, "the finding was moved to "+at.EngID+"; it is "+at.F.Meta.ID+" there", http.StatusConflict)
			return
		}
		s.fail(w, err)
	}
}
