package web

import (
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// subject is what the Details, CVSS and Classification panels show and
// change: a finding, or a template (Tpl is its slug, F its file; it has no engagement). The
// same handlers and templates serve both, under /e/{eng}/f/{fid}/… and
// /templates/{slug}/….
type subject struct {
	store.FindingRef
	Tpl string
}

// ofFinding is the subject of a finding's panels.
func ofFinding(ref store.FindingRef) subject { return subject{FindingRef: ref} }

// ofTemplate is the subject of a template's panels.
func ofTemplate(t store.Template) subject {
	return subject{FindingRef: store.FindingRef{F: t.F}, Tpl: t.Slug}
}

// url is the subject's page.
func (x subject) url() string {
	if x.Tpl != "" {
		return "/templates/" + x.Tpl
	}
	return findingURL(x.EngID, x.Dir)
}

// changedText is an editor's conflict state (conflictText for a finding).
func (x subject) changedText() string {
	if x.Tpl != "" {
		return "The template changed since you read it"
	}
	return conflictText
}

// noChat: a template has no chat, so its panels have no Comment.
func (x subject) noChat() bool { return x.Tpl != "" }

// archived: a finding of an archived engagement, whose Comment is off.
func (s *Server) archived(x subject) bool { return x.Tpl == "" && s.Store.Archived(x.EngID) }

// liveOf is the live refresh of the read panel at view; a template's
// panels have none.
func (s *Server) liveOf(view string, x subject) string {
	if x.Tpl != "" {
		return ""
	}
	return s.liveURL(view, x.FindingRef)
}

// lockedFor reports whether the user may not change x: a finding's status
// or archived engagement (locked), or the right to write templates.
func (s *Server) lockedFor(r *http.Request, x subject) bool {
	if x.Tpl != "" {
		return !canEditTemplates(auth.UserFrom(r.Context()))
	}
	return s.locked(r, x.FindingRef)
}

// readSubject loads the subject of a read panel's GET: a template, or a
// finding as liveRef does.
func (s *Server) readSubject(w http.ResponseWriter, r *http.Request) (subject, bool) {
	if slug := r.PathValue("slug"); slug != "" {
		return s.templateSubject(w, slug)
	}
	ref, ok := s.liveRef(w, r)
	return ofFinding(ref), ok
}

// editSubject loads the subject of an editor's request and answers 403
// unless the user may change it (editRef for a finding).
func (s *Server) editSubject(w http.ResponseWriter, r *http.Request) (subject, bool) {
	if slug := r.PathValue("slug"); slug != "" {
		if s.denyTemplates(w, auth.UserFrom(r.Context())) {
			return subject{}, false
		}
		return s.templateSubject(w, slug)
	}
	ref, ok := s.editRef(w, r)
	return ofFinding(ref), ok
}

func (s *Server) templateSubject(w http.ResponseWriter, slug string) (subject, bool) {
	t, err := s.Store.Template(slug)
	if err != nil {
		s.fail(w, err)
		return subject{}, false
	}
	return ofTemplate(t), true
}

// reread reads x again, after a write.
func (s *Server) reread(x subject) (subject, error) {
	if x.Tpl != "" {
		t, err := s.Store.Template(x.Tpl)
		return ofTemplate(t), err
	}
	ref, err := s.Store.Finding(x.EngID, x.Dir)
	return ofFinding(ref), err
}

// saveDetails writes values to x's details: each row against its base in
// bases, or with bases nil against table, the whole table's base
// (UpdateDetailsRows, UpdateDetails). A template's save is one commit.
func (s *Server) saveDetails(x subject, values, bases map[string]string, table string, u config.User) error {
	if x.Tpl != "" {
		return s.Store.UpdateTemplateDetails(x.Tpl, values, bases, table, u)
	}
	if bases == nil {
		return s.Store.UpdateDetails(x.EngID, x.Dir, values, table, u)
	}
	_, err := s.Store.UpdateDetailsRows(x.EngID, x.Dir, values, bases, u)
	return err
}

// saveCVSS writes ch to x's CVSS rows (UpdateCVSSRows); a template's save
// is one commit, and its vector always sets its severity (it takes no
// override).
func (s *Server) saveCVSS(x subject, ch store.CVSSChange, u config.User) error {
	var err error
	if x.Tpl != "" {
		_, err = s.Store.UpdateTemplateCVSS(x.Tpl, ch, u)
	} else {
		_, err = s.Store.UpdateCVSSRows(x.EngID, x.Dir, ch, u)
	}
	return err
}

// saveRefs writes e to x's references; a template's save is one commit.
func (s *Server) saveRefs(x subject, e store.ReferencesEdit, u config.User) error {
	if x.Tpl != "" {
		return s.Store.UpdateTemplateReferences(x.Tpl, e, u)
	}
	return s.Store.UpdateReferences(x.EngID, x.Dir, e.Rows, e.Base, u)
}
