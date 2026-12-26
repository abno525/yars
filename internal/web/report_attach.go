package web

import (
	"errors"
	"html/template"
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/store"
)

// The pictures of the report sections: one list for all of them, on the Report
// tab and in each section's editor.

// reportAccept are the pictures Add file offers for a report section.
const reportAccept = "image/png,image/jpeg,image/gif,image/webp,image/bmp"

func (s *Server) routesReportAttach(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/report/attachments", s.reportAttachPanel)
	mux.HandleFunc("GET /e/{eng}/report/attachments/{name}", s.reportAttachGet)
	mux.HandleFunc("POST /e/{eng}/report/attachments", s.reportAttachAdd)
	mux.HandleFunc("POST /e/{eng}/report/attachments/{name}/redact", s.reportAttachRedact)
	mux.HandleFunc("POST /e/{eng}/report/attachments/{name}/delete", s.reportAttachDelete)
	mux.HandleFunc("GET /e/{eng}/report/attachments/{name}/purge", s.reportPurgePage)
	mux.HandleFunc("POST /e/{eng}/report/attachments/{name}/purge", s.reportPurgePost)
}

func reportAttachURL(eng string) string { return "/e/" + eng + "/report/attachments" }

// reportAttachFor is the strip and the panel of eng's report pictures as.
func (s *Server) reportAttachFor(r *http.Request, eng string, as []store.Attachment) (*attachView, error) {
	v := &attachView{UploadURL: reportAttachURL(eng), Max: store.MaxAttachment, Accept: reportAccept, Pictures: true}
	purge, edit := s.canPurge(r, eng), !s.Store.Archived(eng)
	kept, err := s.Store.KeptReportAttachments(eng, as)
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		it := attachItemOf(v.UploadURL, a)
		if purge && a.HasOriginal {
			it.PurgeURL = reportPurgeURL(eng, a.Name)
		}
		if edit {
			it.deletable(kept[a.Name])
		}
		v.Items = append(v.Items, it)
	}
	return v, nil
}

// linkReportAttachments points the pictures of a rendered report section at
// their route, as linkAttachments does a finding's.
func linkReportAttachments(h template.HTML, eng string, as []store.Attachment) template.HTML {
	if !store.ValidID(eng) {
		return h
	}
	return linkFiles(h, reportAttachURL(eng)+"/", as)
}

// reportAttachPanel answers the Attachments panel alone. The page asks here why
// an upload got no answer (yarsWhy).
func (s *Server) reportAttachPanel(w http.ResponseWriter, r *http.Request) {
	v, err := s.reportAttach(r, r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "eng_report.html", "attachments_panel", v)
}

// reportAttach is reportAttachFor of the pictures as they are now.
func (s *Server) reportAttach(r *http.Request, eng string) (*attachView, error) {
	as, err := s.Store.ReportAttachments(eng)
	if err != nil {
		return nil, err
	}
	return s.reportAttachFor(r, eng, as)
}

func (s *Server) reportAttachGet(w http.ResponseWriter, r *http.Request) {
	b, err := s.Store.ReadReportAttachment(r.PathValue("eng"), "attachments/"+r.PathValue("name"))
	if err != nil {
		s.fail(w, err)
		return
	}
	sendAttachment(w, b)
}

// reportAttachAdd stores a picture; X-Yars-Name and X-Yars-Insert say what to
// put into the text, as attachmentAdd's do.
func (s *Server) reportAttachAdd(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	name, data, ok := s.takeUpload(w, r)
	if !ok {
		return
	}
	name, err := s.Store.AddReportAttachment(eng, name, data, auth.UserFrom(r.Context()))
	if err != nil {
		s.attachFail(w, err)
		return
	}
	w.Header().Set("X-Yars-Name", name)
	w.Header().Set("X-Yars-Insert", attachMD(name, true))
	s.reportAttached(w, r, eng)
}

// reportAttachRedact replaces a picture with the redacted copy the browser made
// on the version base (attachmentRedact).
func (s *Server) reportAttachRedact(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	_, data, ok := s.takeUpload(w, r)
	if !ok {
		return
	}
	err := s.Store.RedactReportAttachment(eng, r.PathValue("name"), r.URL.Query().Get("base"), data, auth.UserFrom(r.Context()))
	if errors.Is(err, store.ErrConflict) {
		http.Error(w, "Changed since opened", http.StatusConflict)
		return
	}
	if err != nil {
		s.attachFail(w, err)
		return
	}
	s.reportAttached(w, r, eng)
}

// reportAttached answers a stored picture: the editor's strip, and the page's
// Attachments panel, which has no live refresh to follow with.
func (s *Server) reportAttached(w http.ResponseWriter, r *http.Request, eng string) {
	v, err := s.reportAttach(r, eng)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.execAll(w, http.StatusOK, "eng_report.html", drawn{"attach_strip", v}, drawn{"attachments_panel", v})
}

// reportAttachDelete deletes a picture and answers the Attachments panel.
func (s *Server) reportAttachDelete(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	if err := s.Store.DeleteReportAttachment(eng, r.PathValue("name"), auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	v, err := s.reportAttach(r, eng)
	if err != nil {
		s.fail(w, err)
		return
	}
	fileDeleted(w, r)
	s.exec(w, "eng_report.html", "attachments_panel", v)
}
