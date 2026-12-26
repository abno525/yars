package web

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
)

// formMax caps a request body on the website, as MCP caps its requests (a
// section's text comes either way).
const formMax = 2 << 20

// limitBody refuses a body over formMax with 413 before any handler reads
// it. A body sent without a length is read up to the cap first, so a handler
// never parses half a form. A form (URL-encoded) is parsed here, and one that
// could not be read is refused (badForm): a handler's ParseForm, PostForm and
// FormValue then hold the whole form, never an empty one in its place. Git,
// MCP, the uploads (attachments, a redacted copy, a backup to restore, a
// rule's script) and Save all (every open editor's text) set their own caps:
// an outer cap could not be raised inside them.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ownBodyLimit(r) || r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		tooLarge := func() { http.Error(w, "the request is larger than 2 MiB", http.StatusRequestEntityTooLarge) }
		if r.ContentLength > formMax {
			tooLarge()
			return
		}
		if r.ContentLength < 0 {
			b, err := io.ReadAll(io.LimitReader(r.Body, formMax+1))
			if err != nil {
				http.Error(w, "the request could not be read", http.StatusBadRequest)
				return
			}
			if len(b) > formMax {
				tooLarge()
				return
			}
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		}
		if r.Method == http.MethodPost && formBody(r) && badForm(w, r, r.ParseForm()) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// formBody: r's body is a URL-encoded form, which ParseForm reads (a
// multipart one is read by its own handler).
func formBody(r *http.Request) bool {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return mt == "application/x-www-form-urlencoded"
}

// badForm answers a form that could not be read (err, from ParseForm: a
// broken escape, a body cut off, more fields than Go reads) and reports
// whether it did; the handler then writes nothing. 400, or 422 to htmx,
// which would swap a 400 into the target (as bulkBad); a body over its
// handler's own cap (MaxBytesReader) 413.
func badForm(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	var big *http.MaxBytesError
	if errors.As(err, &big) {
		http.Error(w, "the request is larger than "+strconv.FormatInt(big.Limit>>20, 10)+" MiB", http.StatusRequestEntityTooLarge)
		return true
	}
	code := http.StatusBadRequest
	if r.Header.Get("HX-Request") == "true" {
		code = http.StatusUnprocessableEntity
	}
	http.Error(w, "the form could not be read", code)
	return true
}

// formFile is the file sent with a form as field, whose size the form's own
// limit bounds: its name, without a folder, and its bytes. nil: none was
// chosen; an empty file is not nil.
func formFile(r *http.Request, field string) (name string, data []byte, err error) {
	file, head, err := r.FormFile(field)
	if errors.Is(err, http.ErrMissingFile) || errors.Is(err, http.ErrNotMultipart) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	defer file.Close()
	data, err = io.ReadAll(file)
	return filepath.Base(head.Filename), data, err
}

// ownBodyLimit: the request goes to a handler that caps its body itself.
// The upload routes and Save all are matched by their exact shape (a
// section or an action may be named like their last segment).
func ownBodyLimit(r *http.Request) bool {
	p := r.URL.Path
	if strings.HasPrefix(p, "/git/") || p == "/mcp" {
		return true
	}
	if r.Method != http.MethodPost {
		return false
	}
	if p == "/admin/system/restore" || p == "/admin/rules/save" {
		return true
	}
	seg := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	upload := len(seg) == 5 && seg[0] == "e" && seg[2] == "f" && seg[4] == "attachments" // POST /e/{eng}/f/{fid}/attachments
	redact := len(seg) == 7 && seg[0] == "e" && seg[2] == "f" && seg[4] == "attachments" && seg[6] == "redact"
	saveAll := len(seg) == 5 && seg[0] == "e" && seg[2] == "f" && seg[4] == "save-all" // POST /e/{eng}/f/{fid}/save-all
	// POST /e/{eng}/report/attachments and …/{name}/redact
	report := len(seg) >= 4 && seg[0] == "e" && seg[2] == "report" && seg[3] == "attachments" && (len(seg) == 4 || len(seg) == 6 && seg[5] == "redact")
	return upload || redact || saveAll || report
}
