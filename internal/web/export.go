package web

import (
	"errors"
	"net/http"

	"github.com/abno525/yars/internal/store"
)

// exportable statuses: only finished findings leave YARS.
var exportable = []string{"complete", "reported"}

func (s *Server) routesExport(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/export", s.exportForm)
	mux.HandleFunc("POST /e/{eng}/export", s.exportRun)
	mux.HandleFunc("GET /e/{eng}/export/download/{tok}", s.exportDownload)
	mux.HandleFunc("GET /e/{eng}/export/job/{tok}", s.exportJob)
	mux.HandleFunc("GET /e/{eng}/export/preview", s.exportPreview)
	mux.HandleFunc("GET /e/{eng}/export/brand.css", s.brandCSS)
	mux.HandleFunc("POST /e/{eng}/export/history/{id}/retry", s.exportRetry)
	mux.HandleFunc("POST /e/{eng}/export/history/{id}/server", s.exportServerKey)
	s.routesExportSetup(mux)
	s.routesBrands(mux)
	s.routesIssue(mux)
}

// noEngagement reports whether eng is gone. The exports kept in memory outlive
// a deletion, and the team's gate lets directors and admins pass for any ID.
func (s *Server) noEngagement(eng string) bool {
	_, err := s.Store.Engagement(eng)
	return errors.Is(err, store.ErrNotFound)
}
