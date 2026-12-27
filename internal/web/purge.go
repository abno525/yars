package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// purgeView is the confirm page of a purge: of an attachment's or a report
// picture's earlier versions from the git history, or of evidence from
// the server.
type purgeView struct {
	ID, Name, URL, Back string
	Files               []string // Name, and the finding's other names for the same evidence
	Error               string
	Evidence            bool
	// the engagement's other findings with the same evidence: they lose it
	Findings purgeHolders
	// the retests holding the original too, to purge there, or their
	// own copy of the evidence, which stays
	Retests purgeHolders
	// the issued versions with the finding: their stored files stay as they
	// were sent, picture included (a report holds no bytes of evidence)
	Issued purgeHolders
}

// purgeHolders are the links of one cell of the page: to findings by their
// ID, to retests by their name (a retest's copy of the finding, or the retest
// when the copy is gone), or to issued reports by their version. A holder
// without a URL is text.
type purgeHolders []purgeHolder

type purgeHolder struct{ Name, URL string }

// Names is the cell's title.
func (l purgeHolders) Names() string {
	var out []string
	for _, h := range l {
		out = append(out, h.Name)
	}
	return strings.Join(out, ", ")
}

// canPurge: a director or a lead there, in an engagement that is not archived
// (the store's own rule; a withdrawn finding's files can be purged too).
func (s *Server) canPurge(r *http.Request, eng string) bool {
	return canManage(s.in(r, eng)) && !s.Store.Archived(eng)
}

// purgeDenied answers a request canPurge refuses, naming the reason.
func (s *Server) purgeDenied(w http.ResponseWriter, r *http.Request, eng string) bool {
	switch {
	case !canManage(s.in(r, eng)):
		http.Error(w, "only a director or a lead can purge a file", http.StatusForbidden)
	case s.Store.Archived(eng):
		s.fail(w, store.ErrArchived)
	default:
		return false
	}
	return true
}

func purgeURL(ref store.FindingRef, name string) string {
	return findingURL(ref.EngID, ref.Dir) + "/attachments/" + name + "/purge"
}

// renderPurge draws the confirm page. Evidence the server holds goes first;
// the history's page follows it, for a file that has both. errMsg is what a
// purge answered: the page it was posted from is drawn again.
func (s *Server) renderPurge(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Finding, err = s.Store.Finding(p.Eng.ID, r.PathValue("fid")); err != nil {
		s.fail(w, err)
		return
	}
	ref := p.Finding
	if s.purgeDenied(w, r, ref.EngID) {
		return
	}
	name := r.PathValue("name")
	a, exists, err := s.attachmentState(ref, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	posted := r.PostFormValue("what") == "evidence" // purgePost's form
	evidence := a.Evidence && !a.Purged && (errMsg == "" || posted)
	// the page is offered for evidence and for a marked file (the rows with a
	// Purge link); drawn again after a POST, the mark may already be gone
	if !exists || posted && !evidence || (errMsg == "" && !evidence && !a.HasOriginal) {
		http.NotFound(w, r)
		return
	}
	p.Purge = purgeView{ID: ref.F.Meta.ID, Name: name, Files: []string{name}, URL: purgeURL(ref, name), Back: findingURL(ref.EngID, ref.Dir) + "#attachments", Error: errMsg, Evidence: evidence}
	if evidence {
		if p.Purge.Files, err = s.sameEvidence(ref, a); err == nil {
			p.Purge.Findings, p.Purge.Retests, err = s.evidenceHolders(p.User, ref, name)
		}
	} else if p.Purge.Retests, err = s.historyHolders(p.User, ref, name); err == nil {
		p.Purge.Issued, err = s.issuedWith(ref.EngID, ref.F.Meta.ID)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	p.TabTitle = "Purge " + name
	s.renderStatus(w, status, "purge.html", p)
}

// retestName is a retest's name, its ID when it has none.
func (s *Server) retestName(id string) string {
	if e, err := s.Store.Engagement(id); err == nil && e.Name != "" {
		return e.Name
	}
	return id
}

// historyHolders are the retests that hold the original of name too, as viewer
// may read them (addHidden).
func (s *Server) historyHolders(viewer config.User, ref store.FindingRef, name string) (retests purgeHolders, err error) {
	holders, unread, err := s.Store.RetestHolders(ref.EngID, ref.Dir, name)
	if err != nil {
		return nil, err
	}
	hidden := 0
	for _, h := range holders {
		if !s.Store.CanSee(viewer, h.EngID) {
			hidden++
			continue
		}
		u := "/e/" + h.EngID // the copy is gone: its history holds it
		if h.Dir != "" {
			u = findingURL(h.EngID, h.Dir) + "#attachments"
		}
		retests = append(retests, purgeHolder{s.retestName(h.EngID), u})
	}
	for _, id := range unread { // it may hold it too: look there
		if !s.Store.CanSee(viewer, id) {
			hidden++
			continue
		}
		retests = append(retests, purgeHolder{s.retestName(id) + " (could not be read)", "/e/" + id})
	}
	return retests.addHidden(hidden), nil
}

// addHidden is l with how many retests the viewer cannot see: a lead of this
// engagement reads no name of another, but the file stays there all the same.
func (l purgeHolders) addHidden(n int) purgeHolders {
	if n == 0 {
		return l
	}
	return append(l, purgeHolder{Name: strconv.Itoa(n) + " hidden"})
}

// issuedWith are the issued versions that hold the finding id, or all of them
// (id ""), oldest first. Each leads to the panel where a director takes the
// newest one back.
func (s *Server) issuedWith(eng, id string) (out purgeHolders, err error) {
	d := s.Store.DB()
	if d == nil {
		return nil, nil
	}
	is, err := d.Issues(eng)
	for _, r := range slices.Backward(is) {
		if id == "" || slices.Contains(issuedFindings(r), id) {
			out = append(out, purgeHolder{r.Version, "/e/" + eng + "/export#issued"})
		}
	}
	return out, err
}

// sameEvidence are the finding's names for the bytes of evidence a, its own
// first. The server has them once: a purge takes them from every name.
func (s *Server) sameEvidence(ref store.FindingRef, a store.Attachment) ([]string, error) {
	as, err := s.Store.AttachmentsOf(ref)
	names := []string{a.Name}
	for _, o := range as {
		if o.Evidence && o.SHA256 == a.SHA256 && o.Name != a.Name {
			names = append(names, o.Name)
		}
	}
	return names, err
}

// evidenceHolders are the other findings that lose the bytes of evidence name
// in a purge, and the retests that keep their own copy: a retest once, by the
// first of its findings with the file, as a purge there is for all of them, as
// viewer may read them (addHidden).
func (s *Server) evidenceHolders(viewer config.User, ref store.FindingRef, name string) (findings, retests purgeHolders, err error) {
	same, copies, err := s.Store.EvidenceHolders(ref.EngID, ref.Dir, name)
	if err != nil {
		return nil, nil, err
	}
	link := func(to store.FindingRef, name string) purgeHolder {
		return purgeHolder{name, findingURL(to.EngID, to.Dir) + "#attachments"}
	}
	for _, f := range same {
		findings = append(findings, link(f, f.F.Meta.ID))
	}
	copies = slices.CompactFunc(copies, func(a, b store.FindingRef) bool { return a.EngID == b.EngID })
	hidden := 0
	for _, c := range copies {
		if !s.Store.CanSee(viewer, c.EngID) {
			hidden++
			continue
		}
		retests = append(retests, link(c, s.retestName(c.EngID)))
	}
	return findings, retests.addHidden(hidden), nil
}

// attachmentState is the finding's file of that name, if it has one.
func (s *Server) attachmentState(ref store.FindingRef, name string) (a store.Attachment, exists bool, err error) {
	as, err := s.Store.AttachmentsOf(ref)
	if err != nil {
		return store.Attachment{}, false, err
	}
	i := slices.IndexFunc(as, func(a store.Attachment) bool { return a.Name == name })
	if i < 0 {
		return store.Attachment{}, false, nil
	}
	return as[i], true, nil
}

func (s *Server) purgePage(w http.ResponseWriter, r *http.Request) {
	s.renderPurge(w, r, http.StatusOK, "")
}

// purgePost purges what the page asked about: its form names the evidence, so
// one that comes late (sent twice, or purged by someone else meanwhile) never
// rewrites the history of a file that has both.
func (s *Server) purgePost(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	if s.purgeDenied(w, r, ref.EngID) {
		return
	}
	name := r.PathValue("name")
	a, exists, err := s.attachmentState(ref, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	evidence := r.PostFormValue("what") == "evidence"
	// for the history: a file of git, marked or not (a purge that did not
	// finish may have cleared the mark already; the store then finishes it),
	// and evidence that is marked
	if !exists || evidence && (!a.Evidence || a.Purged) || !evidence && a.Evidence && !a.HasOriginal {
		http.NotFound(w, r)
		return
	}
	// both wait for the engagement's lock, and git rewrites the whole history:
	// longer than the server's write timeout allows
	clearDeadlines(w)
	if evidence {
		err := s.Store.PurgeEvidence(ref.EngID, ref.Dir, name, auth.UserFrom(r.Context()))
		if errors.Is(err, store.ErrOldCopy) { // the store logged why
			s.renderPurge(w, r, http.StatusInternalServerError, "Not purged: a copy is left in an engagement the finding was in before; Purge again")
			return
		}
		if err != nil {
			words := "internal error" // purged, and not in the audit log
			if a, _, serr := s.attachmentState(ref, name); serr == nil && !a.Purged {
				words = "Not purged: the file is still there"
			}
			s.failAs(w, err, words)
			return
		}
	} else if !s.purgeHistory(w, r, ref, name) {
		return
	}
	http.Redirect(w, r, findingURL(ref.EngID, ref.Dir)+"#attachments", http.StatusSeeOther)
}

// purgeHistory purges the earlier versions of name from the git history; ok
// is false when it did not, or not wholly, and the request is answered.
func (s *Server) purgeHistory(w http.ResponseWriter, r *http.Request, ref store.FindingRef, name string) (ok bool) {
	err := s.Store.PurgeFromHistory(ref.EngID, ref.Dir, name, auth.UserFrom(r.Context()))
	again := func(status int, errMsg string) { s.renderPurge(w, r, status, errMsg) }
	return s.purged(w, err, again, "eng", ref.EngID, "finding", ref.F.Meta.ID)
}

// purged answers a purge from the history that ended with err, but for its
// success (ok); again draws its page again, with what went wrong, and what
// names the file's place in the log.
func (s *Server) purged(w http.ResponseWriter, err error, again func(status int, errMsg string), what ...any) (ok bool) {
	var elsewhere *gitrepo.ElsewhereError
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrArchived):
		s.fail(w, err)
	case errors.As(err, &elsewhere):
		// nothing changed; the director redacts the copy first (the heading
		// names the file: the one-line slot keeps room for the copy's place)
		again(http.StatusConflict, "An earlier version is also at "+strings.TrimPrefix(elsewhere.At, "findings/")+"; redact it there first")
	case errors.Is(err, store.ErrPurgeIncomplete):
		// the original is out of the history; what failed after it is for
		// the server's log, and a second Purge finishes it
		s.log().Error("purge: purged from history, but not finished", append(what, "err", err)...)
		again(http.StatusInternalServerError, "Purged from history, but not finished (see the server log); Purge again to finish")
	default:
		// before the history was rewritten (the store put the repository
		// back), or putting it back failed: logged as any server error
		s.failAs(w, err, "Not purged: the original is still there")
	}
	return false
}

// renderReportPurge is renderPurge for a picture of the report sections. No
// retest has a copy of it. Which issued versions show the original is not
// known, so all of them are listed.
func (s *Server) renderReportPurge(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if s.purgeDenied(w, r, p.Eng.ID) {
		return
	}
	name := r.PathValue("name")
	a, exists, err := s.reportAttachState(p.Eng.ID, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !exists || errMsg == "" && !a.HasOriginal {
		http.NotFound(w, r)
		return
	}
	p.Purge = purgeView{ID: "Report", Name: name, Files: []string{name}, URL: reportPurgeURL(p.Eng.ID, name), Back: reportAttachBack(p.Eng.ID), Error: errMsg}
	if p.Purge.Issued, err = s.issuedWith(p.Eng.ID, ""); err != nil {
		s.fail(w, err)
		return
	}
	p.TabTitle = "Purge " + name
	s.renderStatus(w, status, "purge.html", p)
}

func reportPurgeURL(eng, name string) string { return reportAttachURL(eng) + "/" + name + "/purge" }

// reportAttachBack is the Report tab at its Attachments panel.
func reportAttachBack(eng string) string { return "/e/" + eng + "/report#attachments" }

// reportAttachState is the report picture of that name, if there is one.
func (s *Server) reportAttachState(eng, name string) (a store.Attachment, exists bool, err error) {
	as, err := s.Store.ReportAttachments(eng)
	i := slices.IndexFunc(as, func(a store.Attachment) bool { return a.Name == name })
	if err != nil || i < 0 {
		return store.Attachment{}, false, err
	}
	return as[i], true, nil
}

func (s *Server) reportPurgePage(w http.ResponseWriter, r *http.Request) {
	s.renderReportPurge(w, r, http.StatusOK, "")
}

func (s *Server) reportPurgePost(w http.ResponseWriter, r *http.Request) {
	eng, name := r.PathValue("eng"), r.PathValue("name")
	if s.purgeDenied(w, r, eng) {
		return
	}
	// marked or not, as purgePost: a purge that did not finish is finished
	_, exists, err := s.reportAttachState(eng, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !exists {
		http.NotFound(w, r)
		return
	}
	clearDeadlines(w) // as purgePost
	err = s.Store.PurgeReportAttachment(eng, name, auth.UserFrom(r.Context()))
	again := func(status int, errMsg string) { s.renderReportPurge(w, r, status, errMsg) }
	if s.purged(w, err, again, "eng", eng) {
		http.Redirect(w, r, reportAttachBack(eng), http.StatusSeeOther)
	}
}
