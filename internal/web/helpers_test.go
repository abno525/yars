package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
)

// Helpers that tests of every page use. The server with its accounts is
// setup (server_test.go), the stylesheet styleSheet (cssrules_test.go).

// hxReq marks a request as one that htmx sent.
var hxReq = map[string]string{"HX-Request": "true"}

// postFile posts a multipart form as user: the fields, and the file name with
// data as the field file ("" as its name: none is chosen).
func (e *env) postFile(t *testing.T, user, path string, fields map[string]string, file, name string, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	if name != "" {
		fw, _ := mw.CreateFormFile(file, name)
		fw.Write(data)
	}
	mw.Close()
	req := httptest.NewRequest("POST", path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks[user]})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// tokensOf are the API tokens of user.
func (e *env) tokensOf(t *testing.T, user string) []db.TokenInfo {
	t.Helper()
	l, err := e.srv.Store.DB().UserTokens(user)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// gate is why the finding fd of acme waits for a check, as the store says it
// now ("" = it does not).
func (e *env) gate(t *testing.T, fd string) string {
	t.Helper()
	ref, err := e.srv.Store.Finding("acme", fd)
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.srv.Store.CheckGate(ref)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// script is the text of a script under static/. No engine runs it here, so a
// test of the text alone needs no server.
func script(t *testing.T, name string) string {
	t.Helper()
	src, err := staticFS.ReadFile("static/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(src)
}

// templateText is the text of a template file, before it is filled in.
func templateText(t *testing.T, name string) string {
	t.Helper()
	src, err := templateFS.ReadFile("templates/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(src)
}

// between returns the HTML from the first from to the next to after it.
func between(b, from, to string) string {
	i := strings.Index(b, from)
	if i < 0 {
		return ""
	}
	j := strings.Index(b[i:], to)
	if j < 0 {
		return b[i:]
	}
	return b[i : i+j]
}

// jsFunc cuts the text of a script from start up to end; it fails when one of
// them is not there.
func jsFunc(t *testing.T, js, start, end string) string {
	t.Helper()
	i := strings.Index(js, start)
	if i < 0 {
		t.Fatalf("script lacks %s", start)
	}
	j := strings.Index(js[i:], end)
	if j < 0 {
		t.Fatalf("script lacks %s after %s", end, start)
	}
	return js[i : i+j]
}

// wantAll fails for each want b lacks.
func wantAll(t *testing.T, where, b string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(b, w) {
			t.Errorf("%s lacks %s", where, w)
		}
	}
}

// footSays is the message msg in the slot of an editor's foot, where a refusal
// stands and nothing moves for it.
func footSays(msg string) string {
	return `<span class="pstate error" data-pstate title="` + msg + `">` + msg + `</span>`
}

// inOrder reports the first of wants that s does not have after the one
// before it.
func inOrder(t *testing.T, what, s string, wants ...string) {
	t.Helper()
	at := 0
	for _, w := range wants {
		i := strings.Index(s[at:], w)
		if i < 0 {
			t.Errorf("%s lacks %q, or has it too early:\n%s", what, w, s)
			return
		}
		at += i + len(w)
	}
}

// tplHas fails for each want the template file lacks.
func tplHas(t *testing.T, file string, wants ...string) {
	t.Helper()
	wantAll(t, file, templateText(t, file), wants...)
}
