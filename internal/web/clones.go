package web

import (
	"net/http"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// clonesOptions are the choices of Other engagements in clones, the setting
// ticked.
func (s *Server) clonesOptions() ([]option, error) {
	hidden, err := s.Store.HidesEngagements()
	return []option{{Value: "shown", Label: "Shown", On: !hidden}, {Value: "hidden", Label: "Hidden", On: hidden}}, err
}

// clonesSave stores Admin › System's Git panel (POST /admin/system/clones):
// whether a clone of the main repository lists the engagements of others
// (Store.SetHidesEngagements, which writes the audit row). The simple
// workflow has no such setting: everyone sees every engagement.
func (s *Server) clonesSave(w http.ResponseWriter, r *http.Request) {
	if s.flow().Simple {
		http.NotFound(w, r)
		return
	}
	v := r.FormValue("clones")
	if v != "shown" && v != "hidden" {
		http.Error(w, "clones is shown or hidden", http.StatusBadRequest)
		return
	}
	if err := s.Store.SetHidesEngagements(v == "hidden", auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/system#clones", http.StatusSeeOther)
}

// clonesAll reports whether u may fetch every engagement that a clone of the
// main repository names: u sees all of them, or git gives u a main
// repository that names u's own only.
func (s *Server) clonesAll(u config.User) (bool, error) {
	if s.Store.SeesAll(u) {
		return true, nil
	}
	return s.Store.HidesEngagements()
}

// mainClone is the command that clones the main repository at url with the
// engagements engs (those the account sees), each on main. git stops a
// recursive clone at the first submodule the account may not fetch (404), so
// only an account that may fetch every one its main repository names (all,
// clonesAll) clones recursively; the others check out their own by path.
// Each line but the last ends with &&: a paste stops at the first failure (a
// clone refused, a yars folder in the way) instead of running the rest in
// the current folder.
func mainClone(url string, all bool, engs []store.Engagement) string {
	const onMain = " &&\ngit submodule foreach -q git switch -q main"
	switch {
	case all:
		return "git clone --recurse-submodules " + url + " && cd yars" + onMain
	case len(engs) == 0:
		return "git clone " + url
	}
	return "git clone " + url + " && cd yars &&\ngit submodule update --init " + engPaths(engs) + onMain
}

// mainCloneLine is mainClone on one line, into findings/, for Developers ›
// Git (which puts the engagements on main on a line of its own, run in
// findings/).
func mainCloneLine(url string, all bool, engs []store.Engagement) string {
	switch {
	case all:
		return "git clone --recurse-submodules " + url + " findings && cd findings"
	case len(engs) == 0:
		return "git clone " + url + " findings && cd findings"
	}
	return "git clone " + url + " findings && cd findings && git submodule update --init " + engPaths(engs)
}

// engPaths are the engagements' folders in the main repository.
func engPaths(engs []store.Engagement) string {
	paths := make([]string, len(engs))
	for i, e := range engs {
		paths[i] = "engagements/" + e.ID
	}
	return strings.Join(paths, " ")
}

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
