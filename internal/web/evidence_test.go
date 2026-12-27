package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

const (
	pdfHead  = "%PDF-1.7\n"
	pcapHead = "\xd4\xc3\xb2\xa1\x02\x00\x04\x00"
	elfHead  = "\x7fELF\x02\x01\x01\x00"
)

// fileWith is a file of n bytes that starts with head.
func fileWith(head string, n int) []byte {
	b := bytes.Repeat([]byte("0123456789abcde\n"), n/16+1)
	copy(b, head)
	return b[:n]
}

// evidenceMax sets attachments.evidence_max_mb.
func (e *env) evidenceMax(mb int) {
	c := e.srv.Store.Config()
	c.Attachments.EvidenceMaxMB = mb
	e.srv.Store.SetConfig(c)
}

// attached is the finding's attachment name, as the store lists it.
func (e *env) attached(t *testing.T, name string) store.Attachment {
	t.Helper()
	as, err := e.srv.Store.Attachments("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(as, func(a store.Attachment) bool { return a.Name == name })
	if i < 0 {
		t.Fatalf("no attachment %s: %+v", name, as)
	}
	return as[i]
}

// nothingStored checks that the finding has no attachment, and the
// engagement no evidence on disk, temporary files included.
func (e *env) nothingStored(t *testing.T) {
	t.Helper()
	if as, err := e.srv.Store.Attachments("acme", fdir); err != nil || len(as) != 0 {
		t.Fatalf("stored: %+v %v", as, err)
	}
	ents, err := os.ReadDir(filepath.Join(e.dir, ".yars", "evidence", "acme"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) || len(ents) != 0 {
		t.Fatalf("left in the evidence folder: %v %v", ents, err)
	}
}

// uploadForm is an upload's body, with its content type: the file, after a
// field of the form that holds note ("" = no such field).
func uploadForm(t *testing.T, note, name string, data []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if note != "" {
		mw.WriteField("note", note)
	}
	fw, err := mw.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	fw.Write(data)
	mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

// uploadReq is user's upload of an already made body.
func (e *env) uploadReq(user, ct string, body io.Reader) *http.Request {
	return e.uploadTo(user, fpath+"/attachments", ct, body)
}

// uploadTo is uploadReq to another address.
func (e *env) uploadTo(user, path, ct string, body io.Reader) *http.Request {
	req := httptest.NewRequest("POST", path, body)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("HX-Request", "true")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks[user]})
	return req
}

// dialUpload opens a connection to srv and sends the head of alice's upload
// of a body of n bytes, with the first of them in the same write. The deadline
// is the test's own: far past what any machine needs.
func (e *env) dialUpload(t *testing.T, srv *httptest.Server, ct string, n int, first []byte) net.Conn {
	t.Helper()
	return e.dialTo(t, srv, fpath+"/attachments", ct, n, first)
}

// dialTo is dialUpload to another address.
func (e *env) dialTo(t *testing.T, srv *httptest.Server, path, ct string, n int, first []byte) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	head := fmt.Appendf(nil, "POST %s HTTP/1.1\r\nHost: yars\r\nCookie: %s=%s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", path, auth.CookieName, e.toks["alice"], ct, n)
	if _, err := conn.Write(append(head, first...)); err != nil {
		t.Fatal(err)
	}
	return conn
}

// answer reads the response on conn.
func answer(t *testing.T, conn net.Conn) (*http.Response, string) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("the answer broke off: %v", err)
	}
	return resp, string(b)
}

// A PDF goes up like any file: the answer is the strip and the link, git has
// one commit, and the store lists it as evidence.
func TestUploadPDFIsEvidence(t *testing.T) {
	e := setup(t)
	before, data := e.commits(t), fileWith(pdfHead, 5000)
	rec := e.sendFile(t, "alice", fpath+"/attachments", "r.pdf", data)
	if rec.Code != 200 || rec.Header().Get("X-Yars-Name") != "r.pdf" || rec.Header().Get("X-Yars-Insert") != "[r.pdf](attachments/r.pdf)" {
		t.Fatalf("upload %d %q %q:\n%.300s", rec.Code, rec.Header().Get("X-Yars-Name"), rec.Header().Get("X-Yars-Insert"), rec.Body.String())
	}
	if b := rec.Body.String(); !strings.Contains(b, `class="attstrip`) || !strings.Contains(b, `title="r.pdf"`) {
		t.Fatalf("the answer is not the strip with the file:\n%s", b)
	}
	if got := e.lastCommit(t); got != "alice|F-001: attach r.pdf" || e.commits(t) != before+1 {
		t.Fatalf("commit %q, %d of them", got, e.commits(t)-before)
	}
	if a := e.attached(t, "r.pdf"); !a.Evidence || a.Purged || a.Size != int64(len(data)) {
		t.Fatalf("listed as %+v", a)
	}
}

// The limit is the configuration's, and the answer names it: for a file just
// over it, and for a body over the cap the route puts on the request.
func TestUploadOverEvidenceLimit(t *testing.T) {
	e := setup(t)
	before := e.commits(t)
	over := func(what, note string, size int, want string) {
		t.Helper()
		body, ct := uploadForm(t, note, "r.pdf", fileWith(pdfHead, size))
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, e.uploadReq("alice", ct, bytes.NewReader(body)))
		if rec.Code != http.StatusRequestEntityTooLarge || strings.TrimSpace(rec.Body.String()) != want {
			t.Fatalf("%s: %d %.300s", what, rec.Code, rec.Body.String())
		}
		e.nothingStored(t)
	}
	e.evidenceMax(2)
	over("one byte over", "", 2<<20+1, "Larger than 2 MB")
	e.evidenceMax(10)
	over("one byte over", "", 10<<20+1, "Larger than 10 MB")
	// the file is within the limit, the request is not
	over("a body past the cap", strings.Repeat("x", 128<<10), 10<<20, "Larger than 10 MB")
	if e.commits(t) != before {
		t.Fatal("a refused file was committed")
	}
}

// A slow line is never cut: the request outlasts both of the server's
// timeouts, and is answered.
func TestUploadOutlivesReadTimeout(t *testing.T) {
	e := setupSerial(t)
	e.srv.uploadIdle = 30 * time.Second
	srv := httptest.NewUnstartedServer(e.h)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	body, ct := uploadForm(t, "", "cap.pcap", fileWith(pcapHead, 300<<10))
	conn := e.dialUpload(t, srv, ct, len(body), nil)
	for piece := range slices.Chunk(body, len(body)/4+1) {
		if _, err := conn.Write(piece); err != nil {
			t.Fatalf("cut off: %v", err)
		}
		time.Sleep(150 * time.Millisecond) // 600 ms in all; longer does no harm
	}
	if resp, b := answer(t, conn); resp.StatusCode != 200 {
		t.Fatalf("a slow upload: %d %.300s", resp.StatusCode, b)
	}
	if a := e.attached(t, "cap.pcap"); !a.Evidence || a.Purged {
		t.Fatalf("listed as %+v", a)
	}
}

// upRec is an upload's connection: it notes, in order, each read of the body
// ("r"), each write of the answer ("w"), and each read ("d") and write ("D")
// deadline set at least half an hour ahead.
type upRec struct {
	*httptest.ResponseRecorder
	body   io.Reader
	start  time.Time
	events []byte
}

func (u *upRec) note(e byte, at time.Time) error {
	if at.After(u.start.Add(30 * time.Minute)) {
		u.events = append(u.events, e)
	}
	return nil
}

func (u *upRec) SetReadDeadline(at time.Time) error  { return u.note('d', at) }
func (u *upRec) SetWriteDeadline(at time.Time) error { return u.note('D', at) }

func (u *upRec) Read(p []byte) (int, error) {
	u.events = append(u.events, 'r')
	return u.body.Read(p)
}

func (u *upRec) Write(p []byte) (int, error) {
	u.events = append(u.events, 'w')
	return u.ResponseRecorder.Write(p)
}

// Every read of the body has the whole idle time, and so has the answer,
// whether the file is stored or refused.
func TestUploadMovesDeadlinePerPiece(t *testing.T) {
	e := setup(t)
	e.srv.uploadIdle = time.Hour
	whole := regexp.MustCompile(`^(dr){8,}Dw+$`)
	for _, f := range []struct {
		name string
		data []byte
		code int
	}{
		{"cap.pcap", fileWith(pcapHead, 100<<10), 200},
		{"a.bin", fileWith(elfHead, 100<<10), http.StatusUnsupportedMediaType},
	} {
		body, ct := uploadForm(t, "", f.name, f.data)
		u := &upRec{ResponseRecorder: httptest.NewRecorder(), body: bytes.NewReader(body), start: time.Now()}
		e.h.ServeHTTP(u, e.uploadReq("alice", ct, io.NopCloser(u)))
		if u.Code != f.code || !whole.Match(u.events) {
			t.Fatalf("%s: %d, reads, writes and deadlines: %s", f.name, u.Code, u.events)
		}
	}
}

// A client that stops sending is cut after the idle time. It leaves nothing
// behind and held no lock. The idle time bounds the server's answer too, so it
// is a second: a busy machine can pause the test for less.
func TestUploadStalledIsCut(t *testing.T) {
	e := setup(t)
	e.srv.uploadIdle = time.Second
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	body, ct := uploadForm(t, "", "r.pdf", fileWith(pdfHead, 300<<10))
	conn := e.dialUpload(t, srv, ct, len(body), body[:len(body)/2])
	resp, b := answer(t, conn) // and nothing more is sent
	if resp.StatusCode != http.StatusBadRequest || strings.Contains(b, "attstrip") {
		t.Fatalf("a stalled upload: %d %.300s", resp.StatusCode, b)
	}
	e.nothingStored(t)
	if rec := e.sendFile(t, "alice", fpath+"/attachments", "next.pdf", fileWith(pdfHead, 5000)); rec.Code != 200 {
		t.Fatalf("the next upload: %d %s", rec.Code, rec.Body.String())
	}
}

// A browser sends the whole file before it reads the answer. The server takes
// all of a file it refuses, or the page would say "Connection lost" in place
// of the reason.
func TestUploadRefusalIsRead(t *testing.T) {
	e := setup(t)
	srv := httptest.NewUnstartedServer(e.h)
	// a buffer that cannot swallow what the server does not read
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		c.(*net.TCPConn).SetReadBuffer(32 << 10)
		return ctx
	}
	srv.Start()
	t.Cleanup(srv.Close)
	send := func(what, path string, data []byte, code int, words string) {
		t.Helper()
		body, ct := uploadForm(t, "", "a.bin", data)
		conn := e.dialTo(t, srv, path, ct, len(body), nil)
		conn.(*net.TCPConn).SetWriteBuffer(32 << 10)
		if _, err := conn.Write(body); err != nil {
			t.Fatalf("%s: the file was not taken: %v", what, err)
		}
		if resp, b := answer(t, conn); resp.StatusCode != code || !strings.Contains(b, words) {
			t.Fatalf("%s: %d %.300s", what, resp.StatusCode, b)
		}
	}
	program := fileWith(elfHead, store.MaxAttachment+2<<20)
	const add = fpath + "/attachments"
	send("a program", add, program, http.StatusUnsupportedMediaType, "only images, text, PDF, pcap, ZIP and video files can be attached")
	e.nothingStored(t)
	// refused before the file is looked at
	e.toComplete(t)
	for _, path := range []string{add, add + "/shot.png/redact"} {
		send("a finding that was completed meanwhile", path, fileWith(pdfHead, 2<<20), http.StatusForbidden, "only a director or a lead can edit it")
	}
	e.nothingStored(t)
}

// What breaks is told apart: a body that ends early is the request's fault,
// a file that cannot be written the server's, with a log line that does not
// name the file.
func TestUploadBrokenBodyAndDisk(t *testing.T) {
	e := setup(t)
	body, ct := uploadForm(t, "", "zqname.pdf", fileWith(pdfHead, 50<<10))
	for _, n := range []int{0, 40, len(body) / 2} { // no part, half a head, half a file
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, e.uploadReq("alice", ct, bytes.NewReader(body[:n])))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("a body cut after %d bytes: %d %.300s", n, rec.Code, rec.Body.String())
		}
		e.nothingStored(t)
	}
	if n := len(e.log.With("request failed")); n != 0 {
		t.Fatalf("a broken body is logged as the server's error:\n%s", e.log.Text())
	}
	// a file where the folder of the evidence would be
	dir := filepath.Join(e.dir, ".yars", "evidence")
	if err := errors.Join(os.RemoveAll(dir), os.WriteFile(dir, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, e.uploadReq("alice", ct, bytes.NewReader(body)))
	if rec.Code != http.StatusInternalServerError || len(e.log.With("request failed")) != 1 {
		t.Fatalf("a disk that does not take the file: %d %.300s\n%s", rec.Code, rec.Body.String(), e.log.Text())
	}
	if strings.Contains(e.log.Text(), "zqname") {
		t.Fatalf("the log names the file:\n%s", e.log.Text())
	}
}

// addEvidence stores data as the finding's evidence name and returns its
// address.
func (e *env) addEvidence(t *testing.T, name string, data []byte) string {
	t.Helper()
	got, err := e.srv.Store.AddFile("acme", fdir, name, bytes.NewReader(data), wAlice)
	if err != nil || got.Name != name {
		t.Fatalf("%s: %+v %v", name, got, err)
	}
	if a := e.attached(t, name); !a.Evidence {
		t.Fatalf("%s is no evidence: %+v", name, a)
	}
	return fpath + "/attachments/" + name
}

// What the disk refuses is the server's error. On the disk the hash is the
// file's name, and the log line has neither that nor the name it was given.
func TestEvidenceDiskErrorsLogNoHash(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every file")
	}
	e := setup(t)
	dir := filepath.Join(e.dir, ".yars", "evidence", "acme")
	url := e.addEvidence(t, "zqname.pdf", fileWith(pdfHead, 5000))
	sum := e.attached(t, "zqname.pdf").SHA256
	// a folder where the next file's bytes would be
	next := fileWith(pdfHead, 6000)
	nextSum := fmt.Sprintf("%x", sha256.Sum256(next))
	if err := errors.Join(os.Chmod(filepath.Join(dir, sum), 0), os.Mkdir(filepath.Join(dir, nextSum), 0o700)); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "bob", "GET", url, nil, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("the download: %d", rec.Code)
	}
	if rec := e.sendFile(t, "alice", fpath+"/attachments", "zqname2.pdf", next); rec.Code != http.StatusInternalServerError {
		t.Errorf("the upload: %d %.300s", rec.Code, rec.Body.String())
	}
	if n := len(e.log.With("request failed")); n != 2 {
		t.Errorf("%d errors in the log", n)
	}
	for _, word := range []string{"zqname", sum, nextSum} {
		if strings.Contains(e.log.Text(), word) {
			t.Errorf("the log has %s:\n%s", word, e.log.Text())
		}
	}
}

// Evidence is sent as a file to save, whole and as it is.
func TestEvidenceDownloadHeaders(t *testing.T) {
	e := setup(t)
	data := fileWith(pdfHead, 5000)
	url := e.addEvidence(t, "r.pdf", data)
	rec := e.do(t, "bob", "GET", url, nil, map[string]string{"Accept": "text/html", "Accept-Encoding": "gzip"})
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("%d, %d bytes", rec.Code, rec.Body.Len())
	}
	for k, want := range map[string]string{
		"Content-Type":            "application/octet-stream",
		"Content-Disposition":     `attachment; filename="r.pdf"`,
		"Content-Length":          "5000",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "sandbox; default-src 'none'",
		"Cache-Control":           "private, no-cache",
		"ETag":                    `"` + e.attached(t, "r.pdf").SHA256 + `"`,
		"Content-Encoding":        "",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
}

// A download that stopped goes on where it was, as long as the bytes are the
// same; a copy that is still good is not sent again.
func TestEvidenceDownloadRange(t *testing.T) {
	e := setup(t)
	data := fileWith(pcapHead, 5000)
	url := e.addEvidence(t, "cap.pcap", data)
	tag := `"` + e.attached(t, "cap.pcap").SHA256 + `"`
	rec := e.do(t, "bob", "GET", url, nil, map[string]string{"Range": "bytes=100-109", "If-Range": tag})
	if rec.Code != http.StatusPartialContent || !bytes.Equal(rec.Body.Bytes(), data[100:110]) || rec.Header().Get("Content-Range") != "bytes 100-109/5000" {
		t.Fatalf("a range: %d %q %q", rec.Code, rec.Header().Get("Content-Range"), rec.Body.String())
	}
	if rec := e.do(t, "bob", "GET", url, nil, map[string]string{"Range": "bytes=100-109", "If-Range": `"other"`}); rec.Code != 200 || rec.Body.Len() != len(data) {
		t.Fatalf("a range of other bytes: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if rec := e.do(t, "bob", "GET", url, nil, map[string]string{"If-None-Match": tag}); rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Fatalf("the same bytes again: %d, %d bytes", rec.Code, rec.Body.Len())
	}
}

// Purged evidence is not found, and its pointer is not sent in its place.
func TestEvidenceDownloadPurged(t *testing.T) {
	e := setup(t)
	url := e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	if err := e.srv.Store.PurgeEvidence("acme", fdir, "cap.pcap", wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "bob", "GET", url, nil, nil); rec.Code != http.StatusNotFound || rec.Header().Get("Content-Disposition") != "" || strings.Contains(rec.Body.String(), "sha256") {
		t.Fatalf("purged: %d %v %.300s", rec.Code, rec.Header(), rec.Body.String())
	}
}

// Evidence is for who sees the finding.
func TestEvidenceDownloadTeamGate(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"}) // on no team
	data := fileWith(pcapHead, 5000)
	url := e.addEvidence(t, "cap.pcap", data)
	for user, code := range map[string]int{"bob": 200, "dora": 200, "pen2": http.StatusNotFound, "": http.StatusSeeOther} {
		rec := e.do(t, user, "GET", url, nil, nil)
		if rec.Code != code || (code == 200) != bytes.Equal(rec.Body.Bytes(), data) {
			t.Errorf("%q: %d, %d bytes", user, rec.Code, rec.Body.Len())
		}
	}
}

// Each piece sent has the whole idle time, and so has what is flushed after
// the handler.
func TestEvidenceDownloadMovesDeadline(t *testing.T) {
	e := setup(t)
	e.srv.uploadIdle = time.Hour
	url := e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 100<<10)) // more than one piece of 32 KiB
	req := httptest.NewRequest("GET", url, nil)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["bob"]})
	w := &deadlineRec{hdr: http.Header{}, start: time.Now()}
	e.h.ServeHTTP(w, req)
	seq := strings.Join(w.events, "")
	writes := strings.Count(seq, "w")
	if w.code != 200 || writes < 3 || seq != strings.Repeat("dw", writes)+"d" {
		t.Fatalf("%d, deadlines and writes: %s", w.code, seq)
	}
}

// A large text is evidence too: an HTML file is saved, never shown.
func TestEvidenceDownloadNeverInline(t *testing.T) {
	e := setup(t)
	data := fileWith("<!DOCTYPE html><script>alert(1)</script>", store.MaxAttachment+1)
	rec := e.do(t, "bob", "GET", e.addEvidence(t, "page.html", data), nil, nil)
	if rec.Code != 200 || rec.Body.Len() != len(data) {
		t.Fatalf("%d, %d bytes", rec.Code, rec.Body.Len())
	}
	if ct, cd := rec.Header().Get("Content-Type"), rec.Header().Get("Content-Disposition"); ct != "application/octet-stream" || cd != `attachment; filename="page.html"` {
		t.Fatalf("%q %q", ct, cd)
	}
}

// Who may add evidence is who may add any file.
func TestUploadGates(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"}) // on no team
	send := func(user string, code int, words string) {
		t.Helper()
		rec := e.sendFile(t, user, fpath+"/attachments", "cap.pcap", fileWith(pcapHead, 5000))
		if rec.Code != code || !strings.Contains(rec.Body.String(), words) {
			t.Fatalf("%s: %d %.300s", user, rec.Code, rec.Body.String())
		}
	}
	send("pen2", http.StatusNotFound, "")
	e.toComplete(t)
	send("alice", http.StatusForbidden, "only a director or a lead can edit it")
	e.nothingStored(t)
	send("dora", 200, `title="cap.pcap"`)
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	send("dora", http.StatusForbidden, "archived")
	if as, _ := e.srv.Store.Attachments("acme", fdir); len(as) != 1 {
		t.Fatalf("stored: %+v", as)
	}
	s := setupSimple(t)
	if rec := s.sendFile(t, "anna", fpath+"/attachments", "cap.pcap", fileWith(pcapHead, 5000)); rec.Code != 200 {
		t.Fatalf("anna: %d %.300s", rec.Code, rec.Body.String())
	}
	if a := s.attached(t, "cap.pcap"); !a.Evidence {
		t.Fatalf("listed as %+v", a)
	}
}
