package web

import (
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

type panel struct {
	Name, Anchor, EditURL, SaveURL, PreviewURL, Raw string
	Tag                                             string // beside the name ("" = none)
	LiveURL                                         string // the read panel alone (live refresh; "" = none)
	Base, Error                                     string
	Open                                            int // open chat threads anchored here
	HTML, Current                                   template.HTML
	Conflict                                        bool // saved meanwhile by someone else: Current is theirs
	NoChat, ReadOnly                                bool // no Comment (the report, a template), or it is off (an archived engagement)
	Presence                                        presView
	Attach                                          *attachView
	Diff                                            *conflictDiff
	OutOfBand                                       bool   // sent out of band (Save all's answer)
	Status                                          string // the finding's, which the editor's requests name (openedHeader)
}

// anchor is a section's id suffix: its name in lower case, letters, marks
// and digits of any script kept, every other run of characters one dash, with
// no length cut (store.Slug, which names folders, keeps ASCII only and cuts
// at 40, so names in other scripts and long names shared an anchor).
func anchor(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) { // marks: vowel signs, accents
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	if out := strings.TrimSuffix(b.String(), "-"); out != "" {
		return out
	}
	return "section"
}

// renderMD renders Markdown through the shared cache (sections, chat and
// preview). A section over finding.MaxBody, from before that limit, is shown
// as it was typed; the exports render it.
func (s *Server) renderMD(src string) template.HTML {
	if finding.TooLong(src) {
		return template.HTML("<pre><code>" + template.HTMLEscapeString(strings.Trim(src, "\n")) + "</code></pre>")
	}
	return s.md.HTML(src)
}

// previewMD is renderMD for a text that is being written: one that no Save
// takes is not rendered, and the preview says why (ok is false).
func (s *Server) previewMD(src string) (h template.HTML, ok bool) {
	if finding.TooLong(src) {
		return template.HTML(`<p class="error">` + template.HTMLEscapeString(finding.ErrTooLong.Error()) + `</p>`), false
	}
	return s.renderMD(src), true
}

// sectionNames lists the sections of f, a finding or a template, in file order,
// followed by configured sections the file lacks.
func (s *Server) sectionNames(f *finding.Finding) []string {
	var names []string
	for _, sec := range f.Sections {
		names = append(names, sec.Name)
	}
	for _, n := range s.conf().Sections {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// sectionPanel is section name, holding body, as a panel and its editor: of a
// finding, a report or a template, whose sections are under at.
func (s *Server) sectionPanel(at, name, body string) panel {
	p := panel{Name: name, Anchor: anchor(name), Raw: strings.Trim(body, "\n"), Base: store.BodyHash(body)}
	if strings.TrimSpace(body) != "" {
		p.HTML = s.renderMD(body)
	}
	p.SaveURL = at + "/s/" + url.PathEscape(name)
	p.EditURL = p.SaveURL + "/edit"
	return p
}

// refuse makes p, the section as it is saved now, the editor after its Save of
// body was refused with err (sectionKept), so that nothing typed is lost, and
// returns the answer's status. conflict is what it says when somebody else
// saved the section meanwhile: their text is shown too.
func (p *panel) refuse(body string, err error, conflict string) int {
	// the foot has room for the reason, not for what the editor says already
	p.Raw, p.Error = body, strings.TrimPrefix(err.Error(), store.ErrInvalidBody.Error()+": ")
	if !errors.Is(err, store.ErrConflict) {
		return http.StatusBadRequest
	}
	p.Current, p.Conflict, p.Error = p.HTML, true, conflict
	return http.StatusConflict
}

// sectionKept reports whether err refuses a section's text and its editor
// answers it, with the text still in it.
func sectionKept(err error) bool {
	return errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrInvalidBody)
}

func (s *Server) panelFor(ref store.FindingRef, name string) panel {
	body, _ := ref.F.Section(name)
	p := s.sectionPanel(findingURL(ref.EngID, ref.Dir), name, body)
	if p.HTML != "" {
		p.HTML = s.linkAttachments(p.HTML, ref)
	}
	p.Presence = presView{URL: presURL(ref, name)}
	p.LiveURL, p.Status = s.liveURL(p.SaveURL, ref), ref.F.Meta.Status
	p.PreviewURL = "/e/" + ref.EngID + "/preview?" + url.Values{"f": {ref.Dir}, "s": {name}}.Encode()
	return p
}

// liveKey identifies what a finding's read panels show: its file, status
// and whether its engagement is archived. A live refresh that sends the key
// its panel was drawn with gets 204 (nothing to swap) while it holds, so a
// change to another finding or a poll tick costs no rendering.
func (s *Server) liveKey(ref store.FindingRef) string {
	return store.BodyHash(ref.Hash + "\x00" + ref.F.Meta.Status + "\x00" + workflow.Shown(ref.F.Meta) + "\x00" + strconv.FormatBool(s.Store.Archived(ref.EngID)))
}

// unchanged answers 204 to a live refresh whose panel is still current. A
// section panel's key also holds its open-thread count (o), which a chat
// message changes without changing the file, and the head's its template's
// newest version and the one dismissed (t), which a save of the template and
// a Dismiss change, and the Jira issue and status it shows (k).
func (s *Server) unchanged(w http.ResponseWriter, r *http.Request, ref store.FindingRef) bool {
	q := r.URL.Query()
	if h := q.Get("h"); h == "" || h != s.liveKey(ref) {
		return false
	}
	if o := q.Get("o"); o != "" && o != strconv.Itoa(s.openIn(r, ref, r.PathValue("section"))) {
		return false
	}
	if t := q.Get("t"); t != "" {
		if l, err := s.Store.TemplateLink(ref); err != nil || t != l.Key() {
			return false
		}
	}
	if k := q.Get("k"); k != "" && k != trackerKey(s.tracked(ref)) {
		return false
	}
	w.WriteHeader(http.StatusNoContent)
	return true
}

// setOpen sets a section panel's open-thread count, which its live
// refresh compares too.
func (p *panel) setOpen(n int) {
	p.Open = n
	if p.LiveURL != "" {
		p.LiveURL += "&o=" + strconv.Itoa(n)
	}
}

// liveURL is a read panel's refresh URL, with the key it is drawn for.
func (s *Server) liveURL(view string, ref store.FindingRef) string {
	return view + "?live=1&h=" + s.liveKey(ref)
}

// headView is the finding page's title column: it refreshes itself when the
// finding changes (a new title or severity by somebody else, a status).
// With Editing it is the title editor in its place (title.go).
type headView struct {
	EngID, EngName, LiveURL string
	Meta                    finding.Meta
	CVSS                    cvssView // the severity pill
	// Lead is the team board's lead the finding was made from ("L-004") and
	// LeadURL the board with it open; "" for a finding without one (its slot
	// stays, empty).
	Lead, LeadURL string
	// Retest is how the latest finished retest the viewer can see ended; nil
	// leaves its slot empty
	Retest *outcomeView
	// Track is the Jira issue it was sent to last; nil leaves its slot empty
	Track *trackView
	// Tpl is the template the finding was made from, and its version
	Tpl tplChip
	// EditURL opens the title editor (a double-click on the title, More ›
	// Rename); "" when the viewer may not change the finding (locked).
	EditURL string
	// OOB: the head's own answer (a live refresh, Cancel, a save), which
	// sends More's Rename, Edit all and Save all along out of band, so they
	// follow a lock as the double-click does; the page draws them in More
	// itself
	OOB bool
	// SaveAllURL is More › Save all's ("" when locked, as EditURL)
	SaveAllURL string
	// OutOfBand: the head or title editor is itself sent out of band (Save
	// all's answer, which swaps nothing in its own place)
	OutOfBand bool
	// the title editor: the title in its box (as typed, after a refusal),
	// the base it is saved against (store.TitleHash), a conflict or
	// refusal, and where Save and Cancel go
	Editing            bool
	Title, Base, Error string
	SaveURL, ViewURL   string
}

// outcomeView is a finished retest of the finding: its copy's page and its
// result.
type outcomeView struct{ URL, Result string }

// outcomes is Index.Outcomes of the retests that r's user can see.
func (s *Server) outcomes(r *http.Request, eng string) (map[string]index.Outcome, error) {
	vis, err := s.Store.Visible(auth.UserFrom(r.Context()))
	if err != nil {
		return nil, err
	}
	return s.Index.Outcomes(eng, vis)
}

func (s *Server) headFor(r *http.Request, ref store.FindingRef, engName string) headView {
	fu := findingURL(ref.EngID, ref.Dir)
	h := headView{EngID: ref.EngID, EngName: engName, LiveURL: s.liveURL(fu+"/head", ref), Meta: ref.F.Meta, CVSS: s.cvssPanel(ofFinding(ref))}
	if !s.locked(r, ref) {
		h.EditURL, h.SaveAllURL = fu+"/title/edit", fu+"/save-all"
	}
	// read by the finding's own engagement and ID: a retest's copy has another
	// engagement, and no lead
	if lead, err := s.Store.LeadOf(ref.EngID, ref.F.Meta.ID, auth.UserFrom(r.Context())); err == nil && lead != "" {
		h.Lead, h.LeadURL = lead, boardQuery{}.url(ref.EngID, lead)
	}
	if os, err := s.outcomes(r, ref.EngID); err != nil {
		s.log().Error("the retest outcomes are not read", "eng", ref.EngID, "finding", ref.F.Meta.ID, "err", err)
	} else if o, ok := os[ref.F.Meta.ID]; ok {
		h.Retest = &outcomeView{URL: findingURL(o.EngID, o.Dir), Result: o.Result}
	}
	if l, err := s.Store.TemplateLink(ref); err != nil {
		s.log().Error("the finding's template is not read", "eng", ref.EngID, "finding", store.LogID(ref.F.Meta.ID), "err", err)
	} else if l.Slug != "" {
		h.Tpl = tplChipOf(l, fu)
		h.Tpl.Warn = s.tplMark(ref, l)
		h.LiveURL += "&t=" + l.Key()
	}
	h.Track = s.tracked(ref)
	h.LiveURL += "&k=" + trackerKey(h.Track)
	return h
}

// findingHead answers the title column alone (live refresh).
func (s *Server) findingHead(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.liveRef(w, r)
	if !ok {
		return
	}
	e, err := s.Store.Engagement(ref.EngID)
	if err != nil {
		s.fail(w, err)
		return
	}
	h := s.headFor(r, ref, e.Name)
	h.OOB = true
	s.exec(w, "finding.html", "finding_head", h)
}

func (s *Server) finding(w http.ResponseWriter, r *http.Request) {
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err == nil {
		s.markFindingRead(r, ref)
	}
	var d wfDenial
	if js := s.flash.take(r, "wfdenied"); js != "" && json.Unmarshal([]byte(js), &d) == nil && d.Path == r.URL.Path {
		s.renderFindingDenied(w, r, http.StatusOK, d.Error, &d)
		return
	}
	if err == nil {
		if to := s.mergedInto(r, ref); to != "" {
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		if to, ok := s.movedTo(r); ok {
			http.Redirect(w, r, findingURL(to.EngID, to.Dir), http.StatusSeeOther)
			return
		}
		if m, ok := s.moveWaits(r); ok {
			http.Redirect(w, r, findingURL(m.FromEng, m.FromDir)+"/move", http.StatusSeeOther)
			return
		}
	}
	s.renderFinding(w, r, http.StatusOK, "")
}

// movedTo is where the finding of r's path was moved to, for one that is not
// there any more. A viewer who may not see that place gets the answer of a
// finding that never was.
func (s *Server) movedTo(r *http.Request) (store.FindingRef, bool) {
	eng, fid := r.PathValue("eng"), r.PathValue("fid")
	if _, err := s.Store.Finding(eng, fid); !errors.Is(err, store.ErrNotFound) {
		return store.FindingRef{}, false
	}
	return s.Store.MovedTo(auth.UserFrom(r.Context()), eng, fid)
}

// sourceParam on a finding's address opens the finding itself where its
// page would lead on to the finding it was merged into.
const sourceParam = "source"

// mergedInto is where the page of src, the finding in r's path, leads instead:
// the finding it was merged into, or "". A merge on the website withdraws
// the source with the reason "merged into <ID>" and writes a merge event
// naming the source into the target's chat (Store.Merge). The database
// records the pair too (the type Duplicate), but a duplicate made by hand
// does not lead on, so the reason and the event are asked for: a reason typed
// by hand has no such event. The target is a finding of the same engagement, or
// of the one it was moved to since, that the viewer may see (atOrMoved) and that
// is not withdrawn: one step, never a chain. The team gate has passed, so a
// stranger never gets here.
func (s *Server) mergedInto(r *http.Request, src store.FindingRef) string {
	if r.URL.Query().Has(sourceParam) || src.F.Meta.Status != workflow.Withdrawn || src.F.Meta.Withdrawn == nil {
		return ""
	}
	id, ok := strings.CutPrefix(src.F.Meta.Withdrawn.Reason, "merged into ")
	if !ok || !store.ValidID(id) {
		return ""
	}
	dst, ok := s.atOrMoved(src.EngID, id, auth.UserFrom(r.Context()))
	if !ok || dst.EngID == src.EngID && dst.Dir == src.Dir || !workflow.Active(dst.F.Meta.Status) {
		return ""
	}
	msgs, err := s.Store.DB().Messages(src.EngID, id) // a move leaves the event with the old number
	if err != nil || !slices.ContainsFunc(msgs, func(m chat.Message) bool { return m.Event == store.EventMerge && m.Text == src.F.Meta.ID }) {
		return ""
	}
	return findingURL(dst.EngID, dst.Dir)
}

// markFindingRead marks the viewer's notices of the finding ref read: its page
// is being opened. It runs before the page is built, since
// the page's top bar counts the unread notices. Only the full page calls
// it, never a part a live event or the poll fetches (a hidden tab would
// clear notices nobody saw), and a browser's prefetch marks nothing. The
// team gate has passed; a finding that cannot be read marks nothing, and a
// failure only leaves the notices unread.
func (s *Server) markFindingRead(r *http.Request, ref store.FindingRef) {
	d := s.Store.DB()
	if d == nil || prefetch(r) {
		return
	}
	u := auth.UserFrom(r.Context())
	if err := d.MarkFindingRead(u.Username, ref.EngID, ref.F.Meta.ID); err != nil {
		s.log().Error("notifications not marked read", "user", u.Username, "eng", ref.EngID, "finding", ref.F.Meta.ID, "err", err)
	}
}

// prefetch tells a request the browser makes ahead of a click (Sec-Purpose,
// and the older Purpose and X-Moz headers): nobody is reading the page yet.
func prefetch(r *http.Request) bool {
	for _, h := range []string{"Sec-Purpose", "Purpose", "X-Purpose", "X-Moz"} {
		if strings.Contains(strings.ToLower(r.Header.Get(h)), "prefetch") || strings.Contains(strings.ToLower(r.Header.Get(h)), "prerender") {
			return true
		}
	}
	return false
}

// renderFinding renders the full finding page, optionally with an error
// banner.
func (s *Server) renderFinding(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	s.renderFindingDenied(w, r, status, errMsg, nil)
}

// renderFindingDenied is renderFinding with a denied workflow action's
// reason panel open again, holding the reason typed (d may be nil).
func (s *Server) renderFindingDenied(w http.ResponseWriter, r *http.Request, status int, errMsg string, d *wfDenial) {
	eng := r.PathValue("eng")
	p, err := s.base(r, eng)
	if err != nil {
		s.fail(w, err)
		return
	}
	var bad *store.UnreadableError
	if p.Finding, err = s.Store.Finding(eng, r.PathValue("fid")); errors.As(err, &bad) {
		// a file written by hand in the data folder: say which and why
		p.Unreadable = "findings/" + bad.Dir + "/finding.md"
		p.Error = bad.Err.Error()
		p.TabTitle = bad.Dir
		s.renderStatus(w, http.StatusUnprocessableEntity, "unreadable.html", p)
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	p.Error = errMsg
	p.Tpl.CanEdit = canEditTemplates(p.User)
	stamp := s.chatStamp(p.Finding)
	msgs, err := s.loadChat(r, p.Finding)
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Chat = s.chatFor(p.Finding, msgs, stamp, false, s.hiddenFor(r, p.Finding), p.User)
	locked := s.locked(r, p.Finding)
	for _, n := range s.sectionNames(p.Finding.F) {
		pn := s.panelFor(p.Finding, n)
		pn.Presence = s.presenceFor(r, p.Finding, n)
		pn.setOpen(p.Chat.BySection[n])
		pn.ReadOnly = p.Archive.On
		if locked {
			pn.EditURL = ""
		}
		p.Panels = append(p.Panels, pn)
	}
	p.CVSS = s.cvssPanel(ofFinding(p.Finding))
	p.CVSS.Locked = locked
	p.Head = s.headFor(r, p.Finding, p.Eng.Name)
	p.Details = s.detailsFor(ofFinding(p.Finding), nil)
	p.Details.Locked = locked
	p.Assets = s.assetsFor(p.Finding, nil)
	p.Assets.Locked = locked
	p.Refs = s.refsFor(ofFinding(p.Finding))
	p.Refs.Locked = locked
	p.CanMerge, p.CanMove = s.canMerge(r, p.Finding), s.canMove(r, p.Finding)
	if p.Dups, err = s.dupsFor(r, p.Finding); err != nil {
		s.fail(w, err)
		return
	}
	p.Dups.Side = true
	p.Retest = s.retestFor(r, p.Finding)
	if p.Attach, err = s.attachFor(r, p.Finding); err != nil {
		s.fail(w, err)
		return
	}
	// fast rule errors also block submit/approve; show them in the bar
	p.WF, p.Checks = s.wfGated(r, p.Finding)
	if d != nil {
		p.WF.reopen(d)
	}
	p.TabTitle = p.Finding.F.Meta.ID + " " + p.Finding.F.Meta.Title
	s.renderStatus(w, status, "finding.html", p)
}
