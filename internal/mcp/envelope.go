package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// Every tool's text is one JSON object: {"ok":true, …} on success,
// {"ok":true,"items":[…],"next":"…"} for a list, and on a refusal (the MCP
// result has isError) {"ok":false,"code":"…","message":"…"}.

// ok renders a success object: {"ok":true, …fields}. fields must marshal
// to a JSON object (anything else is an error) without an "ok" key of its
// own; its keys keep their order.
func ok(fields any) (string, error) {
	b, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	if len(b) < 2 || b[0] != '{' {
		return "", errors.New("ok: not an object")
	}
	if string(b) == "{}" {
		return `{"ok":true}`, nil
	}
	return `{"ok":true,` + string(b[1:]), nil
}

// okMsg is a success with only a message: {"ok":true,"message":"…"}.
func okMsg(msg string) (string, error) {
	return ok(struct {
		Message string `json:"message"`
	}{msg})
}

// list renders a list: {"ok":true,"items":[…],"next":"<cursor or empty>"}.
func list[T any](items []T, next string) (string, error) {
	if items == nil {
		items = []T{}
	}
	return ok(struct {
		Items []T    `json:"items"`
		Next  string `json:"next"`
	}{items, next})
}

// Paging of the list tools: limit (default 50, at most 200) and cursor (the
// next of the previous answer: an offset, as text).
const (
	defaultLimit = 50
	maxLimit     = 200
)

var (
	pLimit  = param{"limit", "how many to return, 1 to 200 (default 50)"}
	pCursor = param{"cursor", "the next of the previous answer, to read on from there"}
)

// page cuts items to the caller's limit and cursor and returns the next
// cursor ("" at the end). A limit outside 1–200 or a cursor that is not a
// whole number from 0 is invalid; a cursor past the end gives an empty page.
func page[T any](a args, items []T) (out []T, next string, err error) {
	limit, off, err := pageArgs(a)
	if err != nil {
		return nil, "", err
	}
	if off >= len(items) {
		return []T{}, "", nil
	}
	end := min(off+limit, len(items))
	if end < len(items) {
		next = strconv.Itoa(end)
	}
	return items[off:end], next, nil
}

// pageArgs reads limit (1–200, default 50) and cursor (a whole number from
// 0, default 0), each a JSON number or its digits in a string (args.whole);
// anything else is invalid.
func pageArgs(a args) (limit, cursor int, err error) {
	limit = defaultLimit
	if n, given, ok := a.whole("limit"); given {
		if !ok || n < 1 || n > maxLimit {
			return 0, 0, refuse("invalid", fmt.Sprintf("limit must be a whole number from 1 to %d", maxLimit))
		}
		limit = n
	}
	if n, given, ok := a.whole("cursor"); given {
		if !ok || n < 0 {
			return 0, 0, refuse("invalid", "cursor must be the next of an earlier answer (a whole number from 0)")
		}
		cursor = n
	}
	return limit, cursor, nil
}

// listPage renders the page of items a asks for.
func listPage[T any](a args, items []T) (string, error) {
	out, next, err := page(a, items)
	if err != nil {
		return "", err
	}
	return list(out, next)
}

// refusal is an error a tool or the gate made with its code. detail is other
// people's text that belongs to it ("" = none): fail puts it under
// "untrusted".
type refusal struct{ code, msg, detail string }

func (e refusal) Error() string { return e.msg }

// refuse is a refusal with code and words.
func refuse(code, msg string) error { return refusal{code: code, msg: msg} }

// codeOf maps an error to its code: not_found, not_allowed, conflict,
// invalid, archived, busy, server_error.
func codeOf(err error) string {
	var r refusal
	var d *workflow.Denied
	switch {
	case errors.As(err, &r): // a tool's own (invalid: a missing argument, an unknown field)
		return r.code
	case errors.Is(err, store.ErrConflict): // a Denied that raced a change too
		return "conflict"
	case errors.Is(err, store.ErrBoardStale): // a lead
		return "conflict"
	case errors.As(err, &d), errors.Is(err, store.ErrBoardLocked):
		return "not_allowed"
	case errors.Is(err, store.ErrNotFound):
		return "not_found"
	case errors.Is(err, store.ErrArchived):
		return "archived"
	case errors.Is(err, store.ErrBusy):
		return "busy"
	case errors.Is(err, store.ErrInvalidValue), errors.Is(err, store.ErrInvalidBody),
		errors.Is(err, store.ErrInvalidChat), errors.Is(err, errAmbiguous):
		return "invalid"
	}
	// the server's own failure (its disk, its database, a file of its own
	// that does not parse), never the caller's mistake
	return "server_error"
}

// internalError is what a caller is told of a failure of the server itself,
// as the website says it: the error's own words can hold a path of the
// server or a statement of its database, and go to the server's log only.
const internalError = "internal error"

// wording is the message a caller gets for err: what explain says, but for
// a server_error only internalError. A finding file that does not parse
// keeps its words (its folder and the parser's complaint about the file's
// own text): the caller needs them to repair it.
func wording(err error) string {
	var bad *store.UnreadableError
	if codeOf(err) == "server_error" && !errors.As(err, &bad) {
		return internalError
	}
	return explain(err)
}

// unreadable splits the error of a finding file that does not parse: the
// server's words, which name the folder, and the parser's, which can quote the
// file. bad is false for another error.
func unreadable(err error) (msg, detail string, bad bool) {
	var e *store.UnreadableError
	if !errors.As(err, &e) || e.Err == nil {
		return "", "", false
	}
	return e.Eng + "/" + e.Dir + ": " + store.ErrUnreadable.Error(), e.Err.Error(), true
}

// fail renders a refusal and its code from an error; the message is what
// wording says. For a finding file that does not parse the message names
// the folder, and the parser's complaint, which can quote the file's own
// text, is under "untrusted" as detail (untrusted.go), as a refusal's is. So
// are the messages of the check results a transition is refused for.
func fail(err error) string {
	out := struct {
		OK      bool         `json:"ok"`
		Code    string       `json:"code"`
		Message string       `json:"message"`
		Theirs  *theirDetail `json:"untrusted,omitempty"`
	}{false, codeOf(err), wording(err), nil}
	if msg, detail, bad := unreadable(err); bad {
		out.Message, out.Theirs = msg, &theirDetail{detail}
	}
	var d *workflow.Denied
	if errors.As(err, &d) {
		out.Theirs = messagesOf(d)
	}
	var r refusal
	if errors.As(err, &r) && r.detail != "" {
		out.Theirs = &theirDetail{r.detail}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// invalid is a refusal of the caller's argument or value (code invalid).
func invalid(format string, a ...any) error {
	return refuse("invalid", fmt.Sprintf(format, a...))
}
