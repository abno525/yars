package web

import "net/http"

// gitBase is the server's address for the clone and MCP addresses a page
// shows: config.yaml's base_url when it is set (read per request: it can
// change while the server runs). Without it the scheme is the server's own
// (--https, or a certificate) and the host is the request's Host header; no
// X-Forwarded-Proto is read, since any client can send one.
func (s *Server) gitBase(r *http.Request) string {
	if b := s.conf().BaseURL; b != "" {
		return b
	}
	scheme := "http"
	if s.HTTPS || r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
