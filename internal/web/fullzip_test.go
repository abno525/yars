package web

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// evidenceZip is a complete F-001 with evidence cap.pcap, n bytes that a ZIP
// cannot make smaller, and the exporters. It returns the bytes.
func (e *env) evidenceZip(t *testing.T, n int) []byte {
	t.Helper()
	data := append([]byte(pcapHead), noise(n)...)
	e.addEvidence(t, "cap.pcap", data)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	return data
}

// inZip is the entry name of the ZIP b.
func inZip(t *testing.T, b []byte, name string) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("not a whole ZIP: %v", err)
	}
	f, err := zr.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

const zippedCap = "acme-evidence/" + fdir + "/cap.pcap"

// lastExport is why acme's last export failed ("" when it did not).
func (e *env) lastExport(t *testing.T) string {
	t.Helper()
	h, err := e.srv.Store.DB().Exports("acme", 1)
	if err != nil || len(h) != 1 || h[0].OK != (h[0].Error == "") {
		t.Fatalf("history %+v %v", h, err)
	}
	return h[0].Error
}

// firstWrite is a response that calls itself when its body begins.
type firstWrite struct {
	*httptest.ResponseRecorder
	once sync.Once
	call func()
}

func (f *firstWrite) Write(p []byte) (int, error) {
	f.once.Do(f.call)
	return f.ResponseRecorder.Write(p)
}

// The Full ZIP has the evidence. It is built in a file that is the server's
// alone and is gone when the request ends: after a download, after a client
// that went away, while it was built or sent, and after a build that failed.
func TestFullZipDownload(t *testing.T) {
	e := setupSerial(t)
	data := e.evidenceZip(t, 100<<10)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	empty := func(when string) {
		t.Helper()
		if ents, err := os.ReadDir(tmp); err != nil || len(ents) != 0 {
			t.Fatalf("%s: left in the temporary folder: %v %v", when, ents, err)
		}
	}

	var mode os.FileMode
	rec := &firstWrite{ResponseRecorder: httptest.NewRecorder(), call: func() {
		ents, _ := os.ReadDir(tmp)
		for _, ent := range ents {
			if fi, err := ent.Info(); err == nil {
				mode = fi.Mode()
			}
		}
		if len(ents) != 1 {
			t.Errorf("while it is sent the temporary folder has %v", ents)
		}
	}}
	e.h.ServeHTTP(rec, e.fullZip(context.Background()))
	if rec.Code != 200 || !bytes.Equal(inZip(t, rec.Body.Bytes(), zippedCap), data) {
		t.Fatalf("full %d, %d bytes", rec.Code, rec.Body.Len())
	}
	for k, want := range map[string]string{
		"Content-Type":            "application/zip",
		"Content-Disposition":     `attachment; filename="acme-full.zip"`,
		"Content-Length":          strconv.Itoa(rec.Body.Len()),
		"Cache-Control":           "no-store",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self'",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	if mode != 0o600 {
		t.Errorf("the file it is built in: %v", mode)
	}
	empty("after a download")
	if why := e.lastExport(t); why != "" {
		t.Errorf("a ZIP that was made: %s", why)
	}

	func() { // the client leaves while it is sent
		defer func() { recover() }() // the handler breaks the connection off
		e.h.ServeHTTP(&failWriter{hdr: http.Header{}}, e.fullZip(context.Background()))
	}()
	empty("after a client that left the download")
	if n := len(e.log.With("export: the download ended part way")); n != 1 {
		t.Errorf("log:\n%s", e.log.Text())
	}

	// the client leaves while it is built: the copy ends there
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	calls := 0
	left := &onDeadline{httptest.NewRecorder(), func() {
		if calls++; calls == 2 { // once the lock is there
			leave()
		}
	}}
	e.h.ServeHTTP(left, e.fullZip(ctx))
	if left.Code != http.StatusInternalServerError || !strings.Contains(left.Body.String(), "export failed: export cancelled") {
		t.Errorf("a client that left the build: %d", left.Code)
	}
	empty("after a client that left the build")
	if why := e.lastExport(t); why != "export cancelled" {
		t.Errorf("history: %q", why)
	}

	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	// a build that fails part way: evidence that is there and is not read
	if err := os.Chmod(filepath.Join(e.dir, ".yars", "evidence", "acme", e.attached(t, "cap.pcap").SHA256), 0); err != nil {
		t.Fatal(err)
	}
	bad := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"full"}, "finding": {fdir}}, nil)
	if bad.Code != http.StatusInternalServerError || !strings.Contains(bad.Body.String(), "export failed: the evidence is not opened") || bad.Header().Get("Content-Disposition") != "" || strings.Contains(bad.Header().Get("Content-Type"), "zip") {
		t.Errorf("a failed build: %d %v", bad.Code, bad.Header())
	}
	empty("after a failed build")
	if why := e.lastExport(t); !strings.HasPrefix(why, "the evidence is not opened") {
		t.Errorf("history: %q", why)
	}
	if l := e.srv.Store.LockStates(); len(l) != 0 {
		t.Errorf("a lock is held: %+v", l)
	}
}

// The Full ZIP has the engagement's workflow state: of an open one as it is
// now, of an archived one the file its repository has.
func TestFullZipHasState(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	inFull := func() []byte {
		t.Helper()
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, e.fullZip(context.Background()))
		if rec.Code != 200 {
			t.Fatalf("full %d", rec.Code)
		}
		return inZip(t, rec.Body.Bytes(), "acme/"+store.StateFileName)
	}
	status := func() (archived bool, st string) {
		t.Helper()
		var f struct {
			Archived *struct{ By string }
			Findings []struct{ ID, Status string }
		}
		b := inFull()
		if err := yaml.Unmarshal(b, &f); err != nil || len(f.Findings) != 1 || f.Findings[0].ID != "F-001" {
			t.Fatalf("%v\n%s", err, b)
		}
		return f.Archived != nil, f.Findings[0].Status
	}
	if archived, st := status(); archived || st != "complete" {
		t.Errorf("open: archived %v, F-001 is %q", archived, st)
	}
	if err := e.srv.Store.Transition("acme", fdir, workflow.Report, "", wDora); err != nil {
		t.Fatal(err)
	}
	if _, st := status(); st != "reported" {
		t.Errorf("after a step: F-001 is %q", st)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	want, err := exec.Command("git", "-C", filepath.Join(e.dir, "engagements", "acme"), "show", "HEAD:"+store.StateFileName).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := inFull(); !bytes.Equal(got, want) || !bytes.Contains(got, []byte("archived:")) {
		t.Errorf("archived:\n%s\nwant\n%s", got, want)
	}
}

// Whether the engagement is archived is read once the ZIP has the lock: one
// that is reopened during the wait is open, also when its file is still there.
func TestFullZipStateIsReadAfterTheWait(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	unlock := sync.OnceFunc(e.srv.Store.LockEngagement("acme"))
	defer unlock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, e.fullZip(context.Background()))
		done <- rec
	}()
	e.waitsForAcme(t, done)
	if err := e.srv.Store.DB().Unarchive("acme"); err != nil {
		t.Fatal(err)
	}
	unlock()
	rec := <-done
	if rec.Code != 200 {
		t.Fatalf("full %d", rec.Code)
	}
	if b := inZip(t, rec.Body.Bytes(), "acme/"+store.StateFileName); bytes.Contains(b, []byte("archived:")) || !bytes.Contains(b, []byte("status: complete")) {
		t.Errorf("reopened during the wait:\n%s", b)
	}
}

// From end to end: a Full ZIP arrives whole though its request outlasts both of
// the server's timeouts, here by its wait for the engagement's lock. Several
// deadlines are set on the way, and it passes without one of them: that none is
// left while the ZIP is built is TestFullZipDeadlineStartsAfterTheWait's.
func TestFullZipOutlivesWriteTimeout(t *testing.T) {
	e := setupSerial(t)
	data := e.evidenceZip(t, 100<<10)
	e.srv.Export.Timeout = time.Minute
	srv := httptest.NewUnstartedServer(e.h)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	unlock := sync.OnceFunc(e.srv.Store.LockEngagement("acme"))
	defer unlock()
	req := e.fullZip(context.Background())
	req.RequestURI = ""
	req.URL, _ = url.Parse(srv.URL + "/e/acme/export")
	time.AfterFunc(900*time.Millisecond, unlock)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%d, %d bytes, %v; history %+v", resp.StatusCode, len(b), err, e.lastExport(t))
	}
	if !bytes.Equal(inZip(t, b, zippedCap), data) {
		t.Fatal("the evidence is not what was added")
	}
}

// Each piece sent has the whole idle time, and so has what is flushed after
// the handler: a slow line is never cut.
func TestFullZipMovesDeadlinePerPiece(t *testing.T) {
	e := setupSerial(t)
	e.evidenceZip(t, 100<<10) // more than one piece of 32 KiB
	e.srv.uploadIdle = time.Hour
	w := &deadlineRec{hdr: http.Header{}, start: time.Now()}
	e.h.ServeHTTP(w, e.fullZip(context.Background()))
	seq := strings.Join(w.events, "")
	writes := strings.Count(seq, "w")
	if w.code != 200 || writes < 3 || seq != strings.Repeat("dw", writes)+"d" {
		t.Fatalf("%d, deadlines and writes: %s", w.code, seq)
	}
}

// While a client takes the ZIP slowly, or not at all, every export worker is
// free, and so is the engagement's lock.
func TestFullZipIsSentWithoutWorkerAndLock(t *testing.T) {
	e := setupSerial(t)
	data := e.evidenceZip(t, 100<<10)
	w, done := newHoldWriter(), make(chan struct{})
	go func() {
		defer close(done)
		e.h.ServeHTTP(w, e.fullZip(context.Background()))
	}()
	release := sync.OnceFunc(func() { close(w.release); <-done })
	defer release()
	select {
	case <-w.started:
	case <-time.After(30 * time.Second):
		t.Fatal("the download never began")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 4 {
		free, err := e.srv.Export.Slot(ctx)
		if err != nil {
			t.Fatalf("an export worker waits for the client: %v", err)
		}
		defer free()
	}
	unlock, err := e.srv.Store.LockEngagementContext(ctx, "acme")
	if err != nil {
		t.Fatalf("the engagement's lock is held while the client takes the download: %v", err)
	}
	unlock()
	release()
	if w.code != 200 || !bytes.Equal(inZip(t, w.body.Bytes(), zippedCap), data) {
		t.Fatalf("the download: %d, %d bytes", w.code, w.body.Len())
	}
}
