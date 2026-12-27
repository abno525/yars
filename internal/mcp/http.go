package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// maxBody caps the body of an MCP request over HTTP; maxUpload caps one
// that calls add_attachment: the base64 of the largest attachment and room
// for the rest of the call.
const (
	maxBody   = 2 << 20
	maxUpload = (store.MaxAttachment+2)/3*4 + 1<<20
)

// uploadCall reports whether msg is a tools/call of add_attachment, read as
// Handle reads it: only such a call may pass maxBody.
func uploadCall(msg []byte) bool {
	r, _, bad := parse(msg)
	if bad != nil || r == nil || r.Method != "tools/call" {
		return false
	}
	var p struct {
		Name string `json:"name"`
	}
	return json.Unmarshal(r.Params, &p) == nil && p.Name == "add_attachment"
}

type tokenKey struct{}

// WithToken attaches the API token a request came with, so each tool call
// is checked against its scopes and engagements.
func WithToken(ctx context.Context, t db.TokenInfo) context.Context {
	return context.WithValue(ctx, tokenKey{}, t)
}

func tokenFrom(ctx context.Context) (db.TokenInfo, bool) {
	t, ok := ctx.Value(tokenKey{}).(db.TokenInfo)
	return t, ok
}

type connKey struct{}

// withConn attaches the connection a request is answered on, so that a tool
// can lift its write deadline (longWait).
func withConn(ctx context.Context, w http.ResponseWriter) context.Context {
	return context.WithValue(ctx, connKey{}, http.NewResponseController(w))
}

// longWait lifts the write deadline of a call that can take longer than the
// server gives one, such as a move that waits for a lock and copies the
// evidence; answer then gives the answer a minute.
func longWait(ctx context.Context) (answer func()) {
	rc, ok := ctx.Value(connKey{}).(*http.ResponseController)
	if !ok {
		return func() {}
	}
	rc.SetWriteDeadline(time.Time{}) // errors: not a net/http connection (tests)
	return func() { rc.SetWriteDeadline(time.Now().Add(time.Minute)) }
}

// bearer is the token of an Authorization value: the scheme word "Bearer"
// in any case, one or more spaces, then the token.
func bearer(h string) (string, bool) {
	scheme, rest, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	return strings.TrimLeft(rest, " "), true
}

// caller is the active account and the MCP token r comes with. ok is false once
// w has the refusal of a request without one, or the server's failure to look
// it up.
func (s *Server) caller(w http.ResponseWriter, r *http.Request, tokens *auth.Tokens) (u config.User, info db.TokenInfo, ok bool) {
	err := auth.ErrRefused
	if tok, has := bearer(r.Header.Get("Authorization")); has {
		u, info, err = tokens.Lookup(strings.TrimSpace(tok), db.TokenMCP)
	}
	switch {
	case errors.Is(err, auth.ErrMustChange):
		http.Error(w, err.Error(), http.StatusForbidden)
		return u, info, false
	case errors.Is(err, auth.ErrRefused):
		w.Header().Set("WWW-Authenticate", `Bearer realm="yars"`)
		http.Error(w, "a valid YARS MCP token is required", http.StatusUnauthorized)
		return u, info, false
	case err != nil:
		s.log().Error("mcp: a token is not looked up", "req", logs.ReqID(r.Context()), "err", err)
		http.Error(w, internalError, http.StatusInternalServerError)
		return u, info, false
	}
	// who asks, on the request's log line: the account and the token's ID
	if rq := logs.RequestFrom(r.Context()); rq != nil {
		rq.SetUser(u.Username)
		rq.SetToken(info.ID)
	}
	return u, info, true
}

// ExportFileRoute is the pattern FileHandler is mounted at.
const ExportFileRoute = "GET " + exportFiles + "{eng}/{job}"

const exportFiles = "/mcp/export/"

// FileHandler sends the file of an export: MCP answers are JSON, and a report
// is not. It takes the tokens the endpoint takes, and asks of one what the tool
// export asks. Only the account that made the export gets its file.
func (s *Server) FileHandler(tokens *auth.Tokens) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, info, ok := s.caller(w, r, tokens)
		if !ok {
			return
		}
		eng := r.PathValue("eng")
		err := s.gate(WithToken(r.Context(), info), u, toolByName["export"], args{"engagement": eng})
		switch code := codeOf(err); {
		case err != nil && code == "not_allowed":
			http.Error(w, err.Error(), http.StatusForbidden)
		case err != nil && code != "not_found":
			s.log().Error("mcp: the file of an export is not sent", "req", logs.ReqID(r.Context()), "user", u.Username, "err", err)
			http.Error(w, internalError, http.StatusInternalServerError)
		case err != nil || !s.Exports.SendFile(w, u, eng, r.PathValue("job")):
			http.Error(w, "not found", http.StatusNotFound)
		}
	})
}

// HTTPHandler serves MCP over HTTP (POST, JSON responses) for holders of a
// YARS MCP token of an active account. No cookies are accepted, so it is not
// exposed to CSRF.
func (s *Server) HTTPHandler(tokens *auth.Tokens) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		user, info, ok := s.caller(w, r, tokens)
		if !ok {
			return
		}
		// MCP 2025-06-18: a version the server does not speak is refused
		if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !slices.Contains(protocols, v) {
			http.Error(w, "unsupported MCP-Protocol-Version "+v+"; this server speaks "+strings.Join(protocols, ", "), http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUpload))
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(body) > maxBody && !uploadCall(body) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		resp := s.Handle(withConn(WithToken(r.Context(), info), w), user, body)
		if resp == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// an error with id null answers input the server could not accept
		// (not JSON, a batch, an invalid notification): MCP wants an HTTP
		// error status for it
		var a struct {
			ID    json.RawMessage `json:"id"`
			Error *rpcErr         `json:"error"`
		}
		if json.Unmarshal(resp, &a) == nil && a.Error != nil && string(a.ID) == "null" {
			w.WriteHeader(http.StatusBadRequest)
		}
		w.Write(resp)
	})
}
