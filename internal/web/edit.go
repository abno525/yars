package web

import (
	"bytes"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// routesEdit registers write routes. New findings exist only under /e/{eng}/.
func (s *Server) routesEdit(mux *http.ServeMux) {
	mux.HandleFunc("GET /engagements/new", s.newEngagementForm)
	mux.HandleFunc("POST /engagements/new", s.newEngagement)
	mux.HandleFunc("GET /e/{eng}/findings/new", s.newFindingForm)
	mux.HandleFunc("POST /e/{eng}/findings/new", s.newFinding)
	mux.HandleFunc("GET /e/{eng}/f/{fid}/s/{section}", s.sectionView)
	mux.HandleFunc("GET /e/{eng}/f/{fid}/s/{section}/edit", s.sectionEdit)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/s/{section}", s.sectionSave)
	mux.HandleFunc("GET /e/{eng}/f/{fid}/s/{section}/presence", s.presenceGet)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/s/{section}/presence", s.presenceBeat)
	mux.HandleFunc("POST /e/{eng}/preview", s.preview)
}

// conflictDiff sets the user's text beside the saved one after a conflict.
type conflictDiff struct {
	By                 string        // who last changed the section
	At                 template.HTML // and when (timeEl)
	ByAI               bool          // the AI made that change for By
	MineBase, TheirsAt string        // short hashes: what the user started from, what is saved
	Mine, Theirs       []histLine
}

// lastChange finds who last changed a section, from the cached file history:
// the newest version that has the text of now and whose parent has another.
// Nobody when a merge wrote the text itself or brought an older one back, or
// the versions are not read that far back. A version that does not parse, or
// does not show the section as its own (finding.Unclear), says nothing of it,
// so the commit that broke the file and the one that repaired it are passed
// over. ai: the AI made that change for them (Fix with AI).
func (s *Server) lastChange(ref store.FindingRef, section string) (by string, at template.HTML, ai bool) {
	vs, err := s.versions(ref)
	if err != nil || len(vs) == 0 {
		return "", "", false
	}
	unclear := ref.F.Unclear()[section] // the text of now is read that way too
	sec := func(raw []byte) (text string, ok bool) {
		if raw == nil {
			return "\x00", true // no file there: not the text of now, an empty one either
		}
		f, err := finding.Parse(raw)
		if err != nil || f.Unclear()[section] && !unclear {
			return "", false
		}
		b, _ := f.Section(section)
		return strings.Trim(b, "\n"), true
	}
	cur, _ := ref.F.Section(section)
	cur = strings.Trim(cur, "\n")
	for _, v := range vs {
		if v.Unread {
			break
		}
		if v.Raw == nil {
			continue // deleted there: what put the finding back has the text before it as its parent
		}
		own, ok := sec(v.Raw)
		parent, pok := sec(v.Parent)
		if !ok || !pok {
			continue
		}
		has, had := own == cur, parent == cur
		if has && !had {
			by, ai = history.Who(v.Author)
			return by, timeEl(v.Time, shapeClock), ai
		}
		if had && !has {
			break // it replaced the text of now, and no commit after it wrote that again: a merge brought it back
		}
	}
	return "", "", false
}

func (s *Server) conflictOf(ref store.FindingRef, section, mine, base string) *conflictDiff {
	theirs, _ := ref.F.Section(section)
	d := &conflictDiff{MineBase: short(base), TheirsAt: short(store.BodyHash(theirs))}
	d.By, d.At, d.ByAI = s.lastChange(ref, section)
	norm := func(t string) string { return strings.Trim(strings.ReplaceAll(t, "\r\n", "\n"), "\n") }
	if old, ok := s.baseText(ref, section, base); ok {
		// each side against the text both started from: what it removed
		// and what it added
		d.Mine = histLines(history.Diff(norm(old), norm(mine)))
		d.Theirs = histLines(history.Diff(norm(old), norm(theirs)))
		return d
	}
	// the base is not in the history: show the two texts against each other
	for _, l := range history.Diff(norm(theirs), norm(mine)) {
		switch l.Op {
		case '+':
			d.Mine = append(d.Mine, histLine{Class: "add", Op: "+", Text: l.Text, No: l.New})
		case '-':
			d.Theirs = append(d.Theirs, histLine{Class: "add", Op: "+", Text: l.Text, No: l.Old})
		default:
			d.Mine = append(d.Mine, histLine{Text: l.Text, No: l.New})
			d.Theirs = append(d.Theirs, histLine{Text: l.Text, No: l.Old})
		}
	}
	return d
}

// baseText finds the section's text whose hash is base in the finding's
// history (newest first). A version without the section holds the empty
// text, as its editor reads it (panelFor).
func (s *Server) baseText(ref store.FindingRef, section, base string) (string, bool) {
	if base == "" {
		return "", false
	}
	vs, err := s.versions(ref)
	if err != nil {
		return "", false
	}
	body := func(raw []byte) (string, bool) {
		f, err := finding.Parse(raw)
		if err != nil {
			return "", false
		}
		b, _ := f.Section(section)
		return b, store.BodyHash(b) == base
	}
	for _, v := range vs {
		if b, ok := body(v.Raw); ok {
			return b, true
		}
	}
	// a text only a merge had is the parent of the commit after it
	for _, v := range vs {
		if b, ok := body(v.Parent); ok {
			return b, true
		}
	}
	return "", false
}

func short(h string) string {
	if len(h) > 7 {
		return h[:7]
	}
	return h
}

// editorPanel is a section's editor: the panel plus who else is editing it
// and the finding's attachments.
func (s *Server) editorPanel(r *http.Request, ref store.FindingRef, name string) (panel, error) {
	p := s.panelFor(ref, name)
	p.Presence = s.presenceFor(r, ref, name)
	a, err := s.attachFor(r, ref)
	if err != nil {
		return p, err
	}
	p.Attach = a
	return p, nil
}

func (s *Server) newEngagementForm(w http.ResponseWriter, r *http.Request) {
	p, err := s.base(r, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	if !p.CanEngs {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	p.Users = s.teamCandidates(p.User)
	s.render(w, "new_engagement.html", p)
}

// isDate: "" or a real YYYY-MM-DD date (what a date input sends).
func isDate(d string) bool {
	if d == "" {
		return true
	}
	t, err := time.Parse("2006-01-02", d)
	return err == nil && t.Format("2006-01-02") == d
}

// teamCandidates are the people a new engagement's creator can put on the
// team: every enabled account but the creator, who is always on it.
func (s *Server) teamCandidates(creator config.User) []config.User {
	var out []config.User
	for _, u := range s.Auth.Users() {
		if !u.Disabled && u.Username != creator.Username {
			out = append(out, u)
		}
	}
	return out
}

func (s *Server) newEngagement(w http.ResponseWriter, r *http.Request) {
	p, err := s.base(r, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	if !p.CanEngs {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	r.ParseForm()
	p.Form = r.PostForm
	p.Users = s.teamCandidates(p.User)
	e := store.Engagement{
		ID: strings.TrimSpace(r.FormValue("id")), Name: strings.TrimSpace(r.FormValue("name")),
		Client: strings.TrimSpace(r.FormValue("client")), Type: "pentest",
		Start: r.FormValue("start"), End: r.FormValue("end"),
	}
	p.FieldErrs = map[string]string{}
	if e.ID == "" {
		p.FieldErrs["id"] = "Required"
	} else if !store.ValidID(e.ID) {
		p.FieldErrs["id"] = "Letters, digits, dot, dash, underscore"
	} else if _, err := s.Store.Engagement(e.ID); err == nil {
		p.FieldErrs["id"] = "ID already used"
	} else if gone, err := s.Store.IDDeleted(e.ID); err != nil {
		s.fail(w, err)
		return
	} else if gone {
		p.FieldErrs["id"] = "ID already used"
	}
	if e.Name == "" {
		p.FieldErrs["name"] = "Required"
	}
	if !isDate(e.Start) {
		p.FieldErrs["start"] = "YYYY-MM-DD"
	}
	if !isDate(e.End) {
		p.FieldErrs["end"] = "YYYY-MM-DD"
	} else if e.Start != "" && e.End != "" && e.End < e.Start {
		p.FieldErrs["end"] = "Before the start"
	}
	if len(p.FieldErrs) == 0 {
		var ticked []string
		for _, u := range p.Users {
			if slices.Contains(r.PostForm["member"], u.Username) {
				ticked = append(ticked, u.Username)
			}
		}
		_, err := s.Store.NewEngagement(e, ticked, p.User)
		switch {
		case err == nil:
			http.Redirect(w, r, "/e/"+e.ID, http.StatusSeeOther)
			return
		case !errors.Is(err, store.ErrEngagementTaken):
			// not about a field: the detail (paths, git output) goes to the log
			s.fail(w, err)
			return
		}
		p.FieldErrs["id"] = "ID already used" // created meanwhile
	}
	s.renderStatus(w, http.StatusBadRequest, "new_engagement.html", p)
}

func (s *Server) newFindingForm(w http.ResponseWriter, r *http.Request) {
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Finders = s.othersEnabled(p.Eng.ID, p.User)
	q := r.URL.Query()
	if p.Tpl, err = s.pickerView(p.Eng.ID, q.Get("q"), q.Get("t"), q.Get("mode")); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "new_finding.html", p)
}

// othersEnabled are the enabled accounts but u's: who can have found a finding
// that u writes.
func (s *Server) othersEnabled(eng string, u config.User) []string {
	all, _ := s.enabledNames(eng)
	return slices.DeleteFunc(all, func(n string) bool { return n == u.Username })
}

// newFinding creates a blank finding, or one from the picked template.
func (s *Server) newFinding(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	p, err := s.base(r, eng)
	if err != nil {
		s.fail(w, err)
		return
	}
	r.ParseForm()
	p.Form = r.PostForm
	title := store.CleanTitle(r.FormValue("title"))
	mode, tpl := r.FormValue("mode"), r.FormValue("template")
	refused := func(status int, msg string) {
		p.Error, p.Finders = msg, s.othersEnabled(eng, p.User)
		if p.Tpl, err = s.pickerView(eng, r.FormValue("q"), tpl, mode); err != nil {
			s.fail(w, err)
			return
		}
		s.renderStatus(w, status, "new_finding.html", p)
	}
	bad := func(msg string) { refused(http.StatusBadRequest, msg) }
	if title == "" {
		bad("Title is required.")
		return
	}
	if store.CheckTitle(title) != nil {
		bad("The title must be one line of 1–200 characters.")
		return
	}
	if mode == "template" && tpl == "" {
		bad("Pick a template.")
		return
	}
	var ref store.FindingRef
	if mode == "template" && tpl != "" {
		ref, err = s.Store.CreateFindingFound(eng, title, tpl, store.TemplateFill{Host: r.FormValue("host"), URL: r.FormValue("url")}, r.PostForm["found_by"], author(p.User))
		for _, no := range []error{store.ErrInvalidValue, store.ErrInvalidBody} {
			if errors.Is(err, no) { // what was typed does not fit
				bad(strings.TrimPrefix(err.Error(), no.Error()+": "))
				return
			}
		}
		if errors.Is(err, store.ErrNotFound) {
			if _, eerr := s.Store.Engagement(eng); eerr == nil {
				bad("Template " + tpl + " not found.")
				return
			}
		}
	} else {
		ref, err = s.Store.CreateFindingFound(eng, title, "", store.TemplateFill{}, r.PostForm["found_by"], author(p.User))
	}
	var denied *workflow.Denied
	if errors.As(err, &denied) { // a finder who has no account any more
		bad(denied.Reason)
		return
	}
	if errors.Is(err, store.ErrArchived) { // while the form was open: what was typed stays on it
		refused(http.StatusForbidden, store.ErrArchived.Error())
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, findingURL(eng, ref.Dir), http.StatusSeeOther)
}

// sectionRef loads the finding and validates that the section is either
// configured or already present in the file.
func (s *Server) sectionRef(w http.ResponseWriter, r *http.Request) (store.FindingRef, string, bool) {
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err != nil {
		s.fail(w, err)
		return ref, "", false
	}
	name := r.PathValue("section")
	for _, n := range s.sectionNames(ref) {
		if n == name {
			return ref, name, true
		}
	}
	http.NotFound(w, r)
	return ref, "", false
}

// openIn counts the open threads on a section of ref, for r's user.
func (s *Server) openIn(r *http.Request, ref store.FindingRef, section string) int {
	msgs, err := s.Store.ChatOf(ref, auth.UserFrom(r.Context())) // ref is read already
	if err != nil {
		return 0
	}
	_, by := chat.OpenCount(msgs)
	return by[section]
}

func (s *Server) sectionView(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("live") != "" {
		// a live refresh: 204 while current, a reload once the finding is gone
		if _, ok := s.liveRef(w, r); !ok {
			return
		}
	}
	if ref, name, ok := s.sectionRef(w, r); ok {
		// Cancel comes here: the editor is closed (a live refresh is not
		// Cancel: the user may be editing it in another tab)
		if r.URL.Query().Get("live") == "" {
			s.presence.leave(presKey{ref.EngID, ref.F.Meta.ID, name}, auth.UserFrom(r.Context()).Username)
		}
		p := s.panelFor(ref, name)
		p.ReadOnly = s.Store.Archived(ref.EngID)
		p.setOpen(s.openIn(r, ref, name))
		p.Presence = s.presenceFor(r, ref, name)
		if s.locked(r, ref) {
			p.EditURL = ""
		}
		s.exec(w, "finding.html", "panel", p)
	}
}

func (s *Server) sectionEdit(w http.ResponseWriter, r *http.Request) {
	if ref, name, ok := s.sectionRef(w, r); ok && s.allowEdit(w, r, ref) {
		s.presence.touch(presKey{ref.EngID, ref.F.Meta.ID, name}, auth.UserFrom(r.Context()).Username)
		p, err := s.editorPanel(r, ref, name)
		if err != nil {
			s.fail(w, err)
			return
		}
		s.exec(w, "finding.html", "editor", p)
	}
}

// sectionPart is the section editor's Save of section name, read from its
// form.
func sectionPart(name string, form url.Values) store.SectionEdit {
	return store.SectionEdit{Name: name, Body: form.Get("body"), Base: form.Get("base")}
}

// sectionRefused is the section's editor after its Save (e) was refused
// (err), with the answer's status: the user's text, so nothing typed is
// lost, over the section now; a conflict shows theirs and who wrote it.
func (s *Server) sectionRefused(r *http.Request, ref store.FindingRef, e store.SectionEdit, err error) (panel, int, error) {
	if cur, ferr := s.Store.Finding(ref.EngID, ref.Dir); ferr == nil {
		ref = cur
	}
	p, perr := s.editorPanel(r, ref, e.Name)
	if perr != nil {
		return p, 0, perr
	}
	p.Raw, p.Error = e.Body, err.Error()
	if !errors.Is(err, store.ErrConflict) {
		return p, http.StatusBadRequest, nil
	}
	p.Current, p.Conflict = p.HTML, true
	p.Diff = s.conflictOf(ref, e.Name, e.Body, e.Base)
	p.Error = conflictText
	if p.Diff.By != "" && p.Diff.By != auth.UserFrom(r.Context()).Username {
		p.Error = "Changed by " + p.Diff.By
	}
	return p, http.StatusConflict, nil
}

// sectionSaved is the section's read panel once its Save was written: the
// user's presence there ends, and the panel keeps its open-thread count and
// follows the chat.
func (s *Server) sectionSaved(r *http.Request, ref store.FindingRef, name string) (panel, error) {
	s.presence.leave(presKey{ref.EngID, ref.F.Meta.ID, name}, auth.UserFrom(r.Context()).Username)
	ref, err := s.Store.Finding(ref.EngID, ref.Dir)
	if err != nil {
		return panel{}, err
	}
	p := s.panelFor(ref, name)
	p.Presence = s.presenceFor(r, ref, name)
	p.setOpen(s.openIn(r, ref, name))
	return p, nil
}

func (s *Server) sectionSave(w http.ResponseWriter, r *http.Request) {
	ref, name, ok := s.sectionRef(w, r)
	if !ok || !s.allowEdit(w, r, ref) {
		return
	}
	r.ParseForm()
	e := sectionPart(name, r.Form)
	err := s.Store.UpdateSection(ref.EngID, ref.Dir, name, e.Body, e.Base, auth.UserFrom(r.Context()))
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrInvalidBody) {
		p, status, err := s.sectionRefused(r, ref, e, err)
		if err != nil {
			s.fail(w, err)
			return
		}
		s.execStatus(w, status, "finding.html", "editor", p)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	p, err := s.sectionSaved(r, ref, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "finding.html", "panel", p)
}

func (s *Server) preview(w http.ResponseWriter, r *http.Request) {
	if _, err := s.Store.Engagement(r.PathValue("eng")); err != nil {
		s.fail(w, err)
		return
	}
	body := r.FormValue("body")
	var buf strings.Builder
	h := s.renderMD(body)
	// f names the finding's folder. It ends up in the answer's src= and
	// href=, so anything that is not a folder name is no finding at all.
	fid := r.URL.Query().Get("f")
	if !store.ValidID(fid) {
		fid = ""
	}
	if fid != "" {
		h = s.linkAttachments(h, store.FindingRef{EngID: r.PathValue("eng"), Dir: fid})
	} else if r.URL.Query().Get("report") == "1" {
		as, _ := s.Store.ReportAttachments(r.PathValue("eng")) // unread: linked without a version
		h = linkReportAttachments(h, r.PathValue("eng"), as)
	}
	buf.WriteString(string(h))
	// Live style hints for the section being edited (fast rules only).
	if sec := r.URL.Query().Get("s"); s.Rules != nil && fid != "" && sec != "" {
		if ref, err := s.Store.Finding(r.PathValue("eng"), fid); err == nil {
			if vs := s.Rules.LintSection(ref.F, sec, body); len(vs) > 0 {
				var hb bytes.Buffer
				if err := s.pages["finding.html"].ExecuteTemplate(&hb, "hints", vs); err == nil {
					buf.WriteString(hb.String())
				}
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(buf.String()))
}
