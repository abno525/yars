package web

import (
	"net/http"
	"sync"
	"time"
)

// flashTTL is how long a one-time secret waits for the page after the
// redirect.
const flashTTL = 5 * time.Minute

// flashes holds one-time values (a new token or webhook secret, the panel that
// was saved) for the page a POST redirects to, keyed by the browser's session: the secret
// never goes into a URL, and reading it removes it.
type flashes struct {
	mu sync.Mutex
	m  map[string]flashEntry
}

type flashEntry struct {
	value   string
	expires time.Time
}

func flashKey(session, kind string) string { return kind + "\x00" + session }

// put keeps value for the next take of kind by the same session.
func (f *flashes) put(r *http.Request, kind, value string) { f.putFor(sessionOf(r), kind, value) }

// putFor is put for a session that begins with the answer.
func (f *flashes) putFor(session, kind, value string) {
	if session == "" {
		return
	}
	k := flashKey(session, kind)
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if f.m == nil {
		f.m = map[string]flashEntry{}
	}
	for key, e := range f.m { // drop what nobody came back for
		if now.After(e.expires) {
			delete(f.m, key)
		}
	}
	f.m[k] = flashEntry{value: value, expires: now.Add(flashTTL)}
}

// take returns the session's value of kind once ("" when there is none).
func (f *flashes) take(r *http.Request, kind string) string {
	session := sessionOf(r)
	if session == "" {
		return ""
	}
	k := flashKey(session, kind)
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.m[k]
	if !ok {
		return ""
	}
	delete(f.m, k)
	if time.Now().After(e.expires) {
		return ""
	}
	return e.value
}

// savedAt is the kind of flash that has the page at path say Saved.
func savedAt(path string) string { return "saved " + path }

// backSaved leads back to the page at path after a save. The page looks as it
// did before, so the panel that was saved says so, once.
func (s *Server) backSaved(w http.ResponseWriter, r *http.Request, path, panel string) {
	s.flash.put(r, savedAt(path), panel)
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// justSaved is the panel of the page r asks for whose save led to it ("" for
// none).
func (s *Server) justSaved(r *http.Request) string { return s.flash.take(r, savedAt(r.URL.Path)) }
