package web

import (
	"errors"
	"image/color"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

// A request with a cookie, and the same one masked.
const (
	reqText   = "GET /login HTTP/1.1\r\nHost: app.example\r\nCookie: sid=4f1d\r\n\r\n"
	reqMasked = "GET /login HTTP/1.1\r\nHost: app.example\r\nCookie: sid=[REDACTED]\r\n\r\n"
)

const versionHeader = "X-Yars-Version"

// redactAt is the address that takes a redacted copy of the finding's
// attachment name, made on the version base.
func redactAt(name, base string) string {
	return fpath + "/attachments/" + name + "/redact?base=" + base
}

// attach uploads a file as alice.
func (e *env) attach(t *testing.T, name string, data []byte) {
	t.Helper()
	if rec := e.sendFile(t, "alice", fpath+"/attachments", name, data); rec.Code != 200 {
		t.Fatalf("upload %s: %d %.300s", name, rec.Code, rec.Body.String())
	}
}

// sentFile is what the server answers for the finding's attachment name: its
// bytes and the version it names.
func (e *env) sentFile(t *testing.T, name string) (body, version string) {
	t.Helper()
	rec := e.do(t, "bob", "GET", fpath+"/attachments/"+name, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("%s: %d", name, rec.Code)
	}
	return rec.Body.String(), rec.Header().Get(versionHeader)
}

// redactCases is a file of each kind that is redacted, with two copies of it.
func redactCases(t *testing.T) []struct{ name, orig, first, second string } {
	return []struct{ name, orig, first, second string }{
		{"shot.png", string(testPNG(t, color.White)), string(testPNG(t, color.Black)), string(testPNG(t, color.Gray{Y: 64}))},
		{"req.txt", reqText, reqMasked, "GET /login HTTP/1.1\r\n\r\n"},
	}
}

// The answer names the version of the bytes it holds, not of the time they
// were stored: the same bytes again are the same version. Evidence is not
// redacted and has none.
func TestAttachmentVersionHeader(t *testing.T) {
	e := setup(t)
	for _, c := range redactCases(t) {
		e.attach(t, c.name, []byte(c.orig))
		body, v1 := e.sentFile(t, c.name)
		if body != c.orig || v1 == "" || v1 != store.BodyHash(body) {
			t.Fatalf("%s: version %q of %d bytes", c.name, v1, len(body))
		}
		for _, data := range []string{c.first, c.orig} {
			if rec := e.sendFile(t, "alice", fpath+"/attachments/"+c.name+"/redact", "blob", []byte(data)); rec.Code != 200 {
				t.Fatalf("%s: redact %d %.300s", c.name, rec.Code, rec.Body.String())
			}
			if body, v := e.sentFile(t, c.name); body != data || v != store.BodyHash(data) || (v == v1) != (data == c.orig) {
				t.Fatalf("%s: version %q, the first was %q", c.name, v, v1)
			}
		}
	}
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	if _, v := e.sentFile(t, "cap.pcap"); v != "" {
		t.Fatalf("evidence has version %q", v)
	}
}

// Bytes and version are of one read. With the version of a second one, a copy of
// a file that changed between the two would pass for a copy of the newer file.
func TestVersionIsOfTheBytesSent(t *testing.T) {
	e := setup(t)
	e.attach(t, "req.txt", []byte(reqText))
	file := filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "attachments", "req.txt")
	next := filepath.Join(e.dir, "next")
	stop, stopped := make(chan bool), make(chan bool)
	go func() { // a new file all the time
		defer close(stopped)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := errors.Join(os.WriteFile(next, []byte(strconv.Itoa(i)), 0o600), os.Rename(next, file)); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	for range 200 {
		if body, v := e.sentFile(t, "req.txt"); v != store.BodyHash(body) {
			t.Fatalf("version %q of %q, want %q", v, body, store.BodyHash(body))
		}
	}
}

// Two redactions made on one version: the second would put back what the first
// masked. It is refused in words the dialog can show, and is no server error.
func TestRedactStale409(t *testing.T) {
	e := setup(t)
	for _, c := range redactCases(t) {
		e.attach(t, c.name, []byte(c.orig))
		_, v := e.sentFile(t, c.name)
		if rec := e.sendFile(t, "alice", redactAt(c.name, v), "blob", []byte(c.first)); rec.Code != 200 || !strings.Contains(rec.Body.String(), `class="attstrip`) {
			t.Fatalf("%s, the first: %d %.300s", c.name, rec.Code, rec.Body.String())
		}
		before := e.commits(t)
		rec := e.sendFile(t, "carol", redactAt(c.name, v), "blob", []byte(c.second))
		if rec.Code != http.StatusConflict || rec.Body.String() != "Changed since opened\n" {
			t.Fatalf("%s, the second: %d %.300s", c.name, rec.Code, rec.Body.String())
		}
		body, now := e.sentFile(t, c.name)
		if body != c.first || e.commits(t) != before {
			t.Fatalf("%s: the refused copy was stored", c.name)
		}
		if rec := e.sendFile(t, "carol", redactAt(c.name, now), "blob", []byte(c.second)); rec.Code != 200 {
			t.Fatalf("%s, opened again: %d %.300s", c.name, rec.Code, rec.Body.String())
		}
	}
	if n := len(e.log.With("request failed")); n != 0 {
		t.Fatalf("a refusal is logged as the server's error:\n%s", e.log.Text())
	}
}

// Of redactions sent at once one is stored, whichever it is.
func TestRedactStaleAtOnce(t *testing.T) {
	e := setup(t)
	e.attach(t, "req.txt", []byte(reqText))
	_, v := e.sentFile(t, "req.txt")
	before := e.commits(t)
	copies := []string{"one\n", "two\n", "three\n", "four\n"}
	codes := make([]int, len(copies))
	done := make(chan bool)
	for i, data := range copies {
		go func() {
			codes[i] = e.sendFile(t, "alice", redactAt("req.txt", v), "blob", []byte(data)).Code
			done <- true
		}()
	}
	for range copies {
		<-done
	}
	stored, _ := e.sentFile(t, "req.txt")
	won := 0
	for i, code := range codes {
		switch {
		case code == 200 && stored == copies[i]:
			won++
		case code != http.StatusConflict:
			t.Errorf("copy %d: %d", i, code)
		}
	}
	if won != 1 || e.commits(t) != before+1 {
		t.Fatalf("answers %v, %d commits, stored %q", codes, e.commits(t)-before, stored)
	}
}

// A page from before the version was asked sends none, and is served.
func TestRedactWithoutBase(t *testing.T) {
	e := setup(t)
	for _, c := range redactCases(t) {
		e.attach(t, c.name, []byte(c.orig))
		for _, url := range []string{fpath + "/attachments/" + c.name + "/redact", redactAt(c.name, "")} {
			for _, data := range []string{c.first, c.second} {
				if rec := e.sendFile(t, "alice", url, "blob", []byte(data)); rec.Code != 200 {
					t.Fatalf("%s: %d %.300s", url, rec.Code, rec.Body.String())
				}
				if body, _ := e.sentFile(t, c.name); body != data {
					t.Fatalf("%s: not stored", url)
				}
			}
		}
	}
}

// A text's tile has Redact as a picture's has: what the file is, its own answer
// says when the dialog opens. An evidence tile has none, purged or not.
func TestTextTileHasRedact(t *testing.T) {
	e := setup(t)
	e.attach(t, "shot.png", testPNG(t, color.White))
	e.attach(t, "req.txt", []byte(reqText))
	e.attach(t, "noext", []byte(reqText))
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	e.addEvidence(t, "log.txt", fileWith("GET / HTTP/1.1\n", store.MaxAttachment+1))
	e.addEvidence(t, "r.pdf", fileWith(pdfHead, 5000))
	if err := e.srv.Store.PurgeEvidence("acme", fdir, "r.pdf", wDora); err != nil {
		t.Fatal(err)
	}
	s := e.attStrip(t)
	for _, name := range []string{"shot.png", "req.txt", "noext"} {
		at := fshort + "/attachments/" + name
		button := `<button type="button" class="ab" data-redact="` + at + `/redact" data-src="` + at + `" data-name="` + name + `">Redact</button></div>`
		if p := attTile(t, s, name); !strings.Contains(p, button) {
			t.Errorf("%s lacks %s:\n%s", name, button, p)
		}
	}
	for _, name := range []string{"cap.pcap", "log.txt", "r.pdf"} {
		if p := attTile(t, s, name); strings.Contains(p, "edact") {
			t.Errorf("evidence has Redact:\n%s", p)
		}
	}
	// a redacted text is marked and purged as a redacted picture is
	if rec := e.sendFile(t, "alice", fpath+"/attachments/req.txt/redact", "blob", []byte(reqMasked)); rec.Code != 200 {
		t.Fatalf("redact %d %.300s", rec.Code, rec.Body.String())
	}
	if p := attTile(t, e.attStrip(t), "req.txt"); !strings.Contains(p, `<span class="histdot"`) {
		t.Errorf("no mark on the tile:\n%s", p)
	}
	if row := e.evRow(t, "dora", "req.txt"); !strings.Contains(row, `href="`+fshort+`/attachments/req.txt/purge">Purge</a>`) {
		t.Errorf("no Purge in the row:\n%s", row)
	}
}

// A mask is shorter than what it hides, so what stood after the first 512 bytes
// moves into them. With a control character there the copy is no text any more,
// and only the file with its secret could go up. A byte order mark in front,
// which the script then writes, keeps it one: for a new file and a stored one.
func TestMaskedCopyStaysText(t *testing.T) {
	e := setup(t)
	token := strings.Repeat("eyJhbGci", 90)
	orig := "POST /upload HTTP/1.1\r\nHost: app.example\r\nCookie: sid=" + token + "\r\n\r\n--b\r\n\r\n\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
	masked := strings.NewReplacer(token, "[REDACTED]", "\x89", "‰").Replace(orig)
	const utf8Mark = "\xef\xbb\xbf"
	e.attach(t, "stored.txt", []byte(orig))
	_, v := e.sentFile(t, "stored.txt")
	for _, c := range []struct{ name, url string }{
		{"new.txt", fpath + "/attachments"},
		{"stored.txt", redactAt("stored.txt", v)},
	} {
		if rec := e.sendFile(t, "alice", c.url, c.name, []byte(masked)); rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s without the mark: %d %.300s", c.name, rec.Code, rec.Body.String())
		}
		if rec := e.sendFile(t, "alice", c.url, c.name, []byte(utf8Mark+masked)); rec.Code != 200 {
			t.Fatalf("%s: %d %.300s", c.name, rec.Code, rec.Body.String())
		}
		// and it opens as a text again
		rec := e.do(t, "bob", "GET", fpath+"/attachments/"+c.name, nil, nil)
		if ct := rec.Header().Get("Content-Type"); rec.Body.String() != utf8Mark+masked || !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("%s is stored as %s: %.300q", c.name, ct, rec.Body.String())
		}
	}
}

// What a redaction refuses for other reasons than the version keeps its own
// answer: the size, the kind, evidence.
func TestRedactTextTooLarge(t *testing.T) {
	e := setup(t)
	e.attach(t, "req.txt", []byte(reqText))
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	_, v := e.sentFile(t, "req.txt")
	before := e.commits(t)
	for _, c := range []struct {
		what, url string
		data      []byte
		code      int
		words     string
	}{
		{"one byte over", redactAt("req.txt", v), fileWith("GET / HTTP/1.1\n", store.MaxAttachment+1), http.StatusRequestEntityTooLarge, "Larger than 10 MB\n"},
		{"a body past the cap", redactAt("req.txt", v), fileWith("GET / HTTP/1.1\n", store.MaxAttachment+128<<10), http.StatusRequestEntityTooLarge, "Larger than 10 MB\n"},
		{"a picture for a text", redactAt("req.txt", v), testPNG(t, color.Black), http.StatusUnsupportedMediaType, "a redacted copy must be of the same kind\n"},
		{"a text for evidence", redactAt("cap.pcap", ""), []byte(reqMasked), http.StatusUnsupportedMediaType, "a redacted copy must be of the same kind\n"},
	} {
		if rec := e.sendFile(t, "alice", c.url, "blob", c.data); rec.Code != c.code || rec.Body.String() != c.words {
			t.Errorf("%s: %d %.300s", c.what, rec.Code, rec.Body.String())
		}
	}
	if body, _ := e.sentFile(t, "req.txt"); body != reqText || e.commits(t) != before {
		t.Fatal("a refused copy was stored")
	}
}
