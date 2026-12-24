package web

import (
	"image/color"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/finding"
)

// A website request's body is at most 2 MiB, as an MCP request's is: a
// larger one is refused with 413 before any handler reads it, with or
// without a length, and before the login too. The uploads keep their own
// larger caps (backlog, Core).
func TestBodyLimit(t *testing.T) {
	e := setup(t)
	big := strings.Repeat("x", 3<<20)
	if rec := e.do(t, "alice", "POST", fpath+"/s/Impact", url.Values{"body": {big}}, nil); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a 3 MiB section: %d", rec.Code)
	}
	if rec := e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {big}}, nil); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a 3 MiB login: %d", rec.Code)
	}
	// no length (chunked): read up to the cap, not cut short, so a handler
	// never sees half a form
	chunked := func(body string) int {
		req := httptest.NewRequest("POST", fpath+"/s/Impact", io.MultiReader(strings.NewReader(body)))
		req.ContentLength = -1
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := chunked(url.Values{"body": {big}}.Encode()); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a 3 MiB section without a length: %d", code)
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	if code := chunked(url.Values{"body": {"Small."}, "base": {e.srv.panelFor(ref, "Impact").Base}}.Encode()); code != http.StatusOK {
		t.Fatalf("a small section without a length: %d", code)
	}
	if ref, _ := e.srv.Store.Finding("acme", fdir); !strings.Contains(string(ref.F.Bytes()), "Small.") {
		t.Fatal("the small section was not saved")
	}
	// an attachment keeps its own 10 MiB cap
	if rec := e.sendFile(t, "alice", fpath+"/attachments", "big.txt", []byte(big)); rec.Code != http.StatusOK {
		t.Fatalf("a 3 MiB attachment: %d %s", rec.Code, rec.Body.String())
	}
	// and so do a report picture and its redacted copy (bytes after a PNG's
	// end are no fault of it)
	pic := append(testPNG(t, color.White), make([]byte, 5<<20)...)
	for _, path := range []string{"/e/acme/report/attachments", "/e/acme/report/attachments/big.png/redact"} {
		if rec := e.sendFile(t, "alice", path, "big.png", pic); rec.Code != http.StatusOK {
			t.Fatalf("a 5 MiB picture to %s: %d %.200s", path, rec.Code, rec.Body.String())
		}
	}
	// only the upload routes themselves: a section, an action or a note
	// named like one is capped (review)
	for _, path := range []string{"/e/acme/report/s/attachments", "/e/acme/report/s/x/redact", fpath + "/s/attachments", fpath + "/s/x%2Fattachments", fpath + "/action/redact", "/e/acme/board/n/1/redact", fpath + "/s/save-all", "/e/acme/board/scans/import", "/e/acme/scans/pick"} {
		req := httptest.NewRequest("POST", path, strings.NewReader(url.Values{"body": {big}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	// nor is a scanner's file: this one is refused for what it holds
	if rec := e.sendFile(t, "alice", "/e/acme/scans/import", "a.nessus", []byte(big)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not a Nessus, Burp, Nmap, Nuclei, SARIF or CSV file") {
		t.Fatalf("a 3 MiB scan: %d %.300s", rec.Code, rec.Body.String())
	}
	// a backup to restore is not held to 2 MiB
	if rec := e.do(t, "dora", "POST", "/admin/system/restore", url.Values{"x": {big}}, nil); rec.Code == http.StatusRequestEntityTooLarge && strings.Contains(rec.Body.String(), "larger than 2 MiB") {
		t.Fatal("a restore upload was capped at 2 MiB")
	}
}

// A form the server cannot read (a broken escape, a body cut off, more
// fields than Go reads) is refused before any handler reads it: 400, or 422
// to htmx, which would swap a 400 into the editor's place. Nothing is
// written (before: every handler read it as an empty form, so the assets
// editor's Save wrote an empty list and a section's Save an empty section).
func TestUnreadableFormWritesNothing(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	if err := st.UpdateSection("acme", fdir, "Impact", "Kept.", "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateAssets("acme", fdir, []finding.Asset{{Host: "kept.example"}}, "", wDora); err != nil {
		t.Fatal(err)
	}
	post := func(user, path string, body io.Reader, length int64, hdr map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("POST", path, body)
		req.ContentLength = length
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks[user]})
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec
	}
	broken := "n=1&base=x&body=%zz"
	before := e.commits(t)
	for _, c := range []struct{ user, path string }{
		{"alice", fshort + "/assets"}, {"alice", fshort + "/s/Impact"}, {"alice", fshort + "/details"}, {"alice", fshort + "/cvss"},
		{"alice", fshort + "/title"}, {"alice", fshort + "/save-all"}, {"alice", fshort + "/chat"}, {"alice", "/e/acme/findings/new"},
		{"alice", "/e/acme/board"}, {"alice", "/settings/prefs"}, {"dora", "/admin/users"}, {"dora", "/e/acme/settings"}, {"", "/login"},
	} {
		if rec := post(c.user, c.path, strings.NewReader(broken), int64(len(broken)), nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "the form could not be read") {
			t.Errorf("%s: %d %.200s", c.path, rec.Code, rec.Body.String())
		}
		if rec := post(c.user, c.path, strings.NewReader(broken), int64(len(broken)), hxReq); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s from htmx: %d", c.path, rec.Code)
		}
	}
	// a body that ends before its length (the connection dropped)
	for _, path := range []string{fshort + "/assets", fshort + "/s/Impact"} {
		cut := io.MultiReader(strings.NewReader("n=0&op=&body="), iotest.ErrReader(io.ErrUnexpectedEOF))
		if rec := post("alice", path, cut, 4096, hxReq); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s cut off: %d", path, rec.Code)
		}
	}
	ref, err := st.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := ref.F.Section("Impact"); e.commits(t) != before || strings.TrimSpace(body) != "Kept." || len(ref.F.Meta.Assets) != 1 {
		t.Fatalf("%d commits, Impact %q, assets %v", e.commits(t)-before, body, ref.F.Meta.Assets)
	}
}
