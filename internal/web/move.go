package web

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// moveView is the Move confirm page.
type moveView struct {
	ID, Title, URL, Back, Error string
	Off                         bool // the finding cannot move at all: no button
	Waits                       bool // a move that is not finished: its engagement and its Team are fixed
	Gone                        bool // it waits with the finding deleted here: nothing left to count
	Targets                     []moveTarget
	Parts, NotMoved             []mergePart
	Names                       []moveName // names of this engagement that go along in the text
	Exports                     []moveExport
	Issued                      purgeHolders // the issued versions with the finding
	Authors                     []string
	Team                        bool // there are teams (not in the simple workflow)
	AddTeam                     bool // Add to the team is ticked
}

// moveExport is a page or an issue the finding became, which stays the old
// number's.
type moveExport struct{ Destination, ID, URL string }

// moveName is a name the finding's template put in: whose, the name, and the
// places that have it.
type moveName struct{ Label, Value, In string }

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

// movesFrom is whether the account can move findings out of eng: a director, or
// a lead of it who leads another engagement too.
func (s *Server) movesFrom(r *http.Request, eng string) bool {
	u := auth.UserFrom(r.Context())
	if canManage(u) {
		return true
	}
	d := s.Store.DB()
	if d == nil || !canManage(s.in(r, eng)) {
		return false
	}
	roles, err := d.MemberRoles(u.Username)
	if err != nil {
		s.log().Error("the roles of an account are not read", "user", u.Username, "err", err)
	}
	for e, role := range roles {
		if e != eng && role == store.MemberLead {
			return true
		}
	}
	return false
}

// canMove is whether the finding's menu has Move to: for who may (movesFrom),
// on a draft or a finding in verification that is no retest's copy, in an
// engagement that is not archived. What else keeps it where it is the page says.
func (s *Server) canMove(r *http.Request, ref store.FindingRef) bool {
	m := ref.F.Meta
	return s.Store.DB() != nil && !s.Store.Archived(ref.EngID) &&
		(m.Status == "draft" || m.Status == "verification") && (m.Retest == nil || m.Retest.Source == "") && s.movesFrom(r, ref.EngID)
}

// moveDenied answers somebody who can move nothing from here (movesFrom).
func (s *Server) moveDenied(w http.ResponseWriter, r *http.Request) bool {
	eng := r.PathValue("eng")
	if s.movesFrom(r, eng) {
		return false
	}
	http.Error(w, "only a director or a lead of both engagements can move a finding", http.StatusForbidden)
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
		open, waits, oerr := s.Store.OpenMove(p.Eng.ID, r.PathValue("fid"))
		switch {
		case !errors.Is(err, store.ErrNotFound):
			s.fail(w, err)
		case oerr != nil:
			s.fail(w, oerr)
		case waits && !canManage(s.in(r, open.ToEng)): // a director began it: theirs to end
			http.Error(w, store.NotTheirs(open.FromFid).Error(), http.StatusConflict)
		case waits:
			s.renderMoveGone(w, status, p, open, errMsg)
		case errMsg == "":
			s.fail(w, err)
		case to == "": // nothing was asked of the store yet
			s.moveGone(w, r, err)
		default: // there is no page to say it on
			http.Error(w, errMsg, http.StatusConflict)
		}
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
		v.Off = !canManage(s.in(r, open.ToEng)) // a director began it: theirs to end
		switch {
		case v.Off: // whatever a POST answered
			v.Error = store.NotTheirs(m.ID).Error()
		case v.Error == "":
			v.Error = store.NotFinished(m.ID).Error()
		}
	} else if err := s.Store.MoveBlock(ref, p.User); err != nil {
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
	targets, err := s.Store.MoveTargets(ref, p.User)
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
	if err := s.moveParts(r, &v, ref); err != nil {
		s.fail(w, err)
		return
	}
	p.Move, p.TabTitle = v, "Move "+m.ID
	s.renderStatus(w, status, "move.html", p)
}

// renderMoveGone draws the page of the move m, which stopped after it deleted
// the finding here: its engagement, its Team and the button that ends it.
func (s *Server) renderMoveGone(w http.ResponseWriter, status int, p *page, m db.Move, errMsg string) {
	to, err := s.Store.Engagement(m.ToEng)
	if err != nil {
		s.fail(w, err)
		return
	}
	if errMsg == "" {
		errMsg = store.NotFinished(m.FromFid).Error()
	}
	t := moveTarget{ID: to.ID, Name: to.Name, AI: "On", On: true}
	if to.AIOff() {
		t.AI = "Off"
	}
	p.Finding = store.FindingRef{}
	p.Move = moveView{ID: m.FromFid, Title: m.FromFid, URL: findingURL(m.FromEng, m.FromDir) + "/move", Back: "/e/" + m.FromEng, Error: errMsg,
		Waits: true, Gone: true, Targets: []moveTarget{t}, Team: !s.flow().Simple, AddTeam: len(m.Team) > 0}
	p.TabTitle = "Move " + m.FromFid
	s.renderStatus(w, status, "move.html", p)
}

// moveGone answers a POST for a finding that is not here: where it was moved
// to, or err.
func (s *Server) moveGone(w http.ResponseWriter, r *http.Request, err error) {
	if at, ok := s.movedTo(r); ok { // pressed in a second tab
		http.Error(w, movedText(at), http.StatusConflict)
		return
	}
	s.fail(w, err)
}

// movedText says where a moved finding is now.
func movedText(at store.FindingRef) string {
	return "the finding was moved to " + at.EngID + "; it is " + at.F.Meta.ID + " there"
}

// moveWaits is whether the finding of r's path is gone and its move is not
// finished, for who can end it on the Move page.
func (s *Server) moveWaits(r *http.Request) (db.Move, bool) {
	eng, fid := r.PathValue("eng"), r.PathValue("fid")
	if !canManage(s.in(r, eng)) {
		return db.Move{}, false
	}
	if _, err := s.Store.Finding(eng, fid); !errors.Is(err, store.ErrNotFound) {
		return db.Move{}, false
	}
	m, waits, err := s.Store.OpenMove(eng, fid)
	return m, waits && err == nil && canManage(s.in(r, m.ToEng))
}

// commentsOf counts the threads of ref's chat that a person wrote in.
func (s *Server) commentsOf(r *http.Request, ref store.FindingRef) (int, error) {
	msgs, err := s.loadChat(r, ref)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, it := range chat.Timeline(msgs) {
		if it.Thread != nil && it.Thread.ByPeople() {
			n++
		}
	}
	return n, nil
}

// moveParts fills in what goes along with ref and what stays.
func (s *Server) moveParts(r *http.Request, v *moveView, ref store.FindingRef) error {
	m, d := ref.F.Meta, s.Store.DB()
	atts, err := s.Store.AttachmentsOf(ref)
	if err != nil {
		return err
	}
	threads, err := s.commentsOf(r, ref)
	if err != nil {
		return err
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
	labels := map[string]string{"client": "Client name", "engagement": "Engagement name"}
	for _, n := range store.OldNames(ref) {
		v.Names = append(v.Names, moveName{labels[n.Field], n.Value, strings.Join(n.In, ", ")})
	}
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
	// it waits for both engagements' locks, and copies the evidence where the
	// disk has no links: longer than the server's write timeout allows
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
		s.moveGone(w, r, err)
	}
}
