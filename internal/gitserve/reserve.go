package gitserve

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// reserveMaxBody caps the body of POST /git/e/<id>/reserve, which is not
// read: the request is its address.
const reserveMaxBody = 1 << 10

// reservedIDs is what the file of a new finding needs from the server: the
// numbers, who they are reserved for and the team's sections.
type reservedIDs struct {
	IDs      []string `json:"ids"`
	Author   string   `json:"author"`
	Sections []string `json:"sections"`
}

// reserve answers POST /git/e/<eng>/reserve?count=5 (1 without count): the
// next finding IDs, reserved for u. A token (tok, nil for a password) needs
// the Create findings action.
func (s *Server) reserve(w http.ResponseWriter, r *http.Request, u config.User, tok *db.TokenInfo, eng string) {
	if s.Reserve == nil {
		http.NotFound(w, r)
		return
	}
	if r.ContentLength != 0 {
		// net/http reads the rest of a small body before it answers: a client
		// that never sends it does not hold the answer
		http.NewResponseController(w).SetReadDeadline(time.Now().Add(lintReadTimeout))
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if tok != nil && !tok.Allows("create") {
		http.Error(w, "this token cannot create findings", http.StatusForbidden)
		return
	}
	if r.ContentLength > reserveMaxBody {
		http.Error(w, "the request takes no body", http.StatusRequestEntityTooLarge)
		return
	}
	answer := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	refuse := func(code int, text string) { answer(code, map[string]string{"error": text}) }
	count := 1
	if q := r.URL.Query(); q.Has("count") {
		// what is no number is 0, which the store refuses as any other count
		count, _ = strconv.Atoi(q.Get("count"))
	}
	ids, err := s.Reserve(eng, count, u)
	switch {
	case errors.Is(err, store.ErrInvalidValue):
		refuse(http.StatusUnprocessableEntity, strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": "))
		return
	case errors.Is(err, store.ErrArchived):
		refuse(http.StatusConflict, "the engagement is archived (read only)")
		return
	case errors.Is(err, store.ErrNotFound):
		noEngagement(w)
		return
	case err != nil:
		logs.Or(s.Logger).Error("git: the finding numbers are not reserved", "eng", eng, "user", u.Username, "err", err)
		http.Error(w, "could not reserve the numbers", http.StatusInternalServerError)
		return
	}
	out := reservedIDs{IDs: ids, Author: u.Username, Sections: []string{}}
	if s.Sections != nil {
		out.Sections = append(out.Sections, s.Sections()...)
	}
	answer(http.StatusOK, out)
}
