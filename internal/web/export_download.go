package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

// downloads are the built-in files.
var downloads = []builtin{
	{ID: "pdf", Name: "PDF report", Sub: "pandoc · xelatex", Pandoc: true},
	{ID: "docx", Name: "Word report", Sub: "pandoc · docx", Pandoc: true},
	{ID: "zip", Name: "Confluence import", Sub: "ZIP · HTML + images"},
	{ID: "full", Name: "Full export", Sub: "ZIP · findings + git"},
	{ID: "csv", Name: "CSV", Sub: "csv · summary", Data: true},
	{ID: "json", Name: "JSON", Sub: "json · full", Data: true},
	{ID: "sarif", Name: "SARIF", Sub: "sarif · 2.1.0", Data: true},
}

// downloadOff: this server can't make the built-in file d.
func (s *Server) downloadOff(d builtin) bool {
	return (d.Pandoc || d.Data) && s.Export == nil || d.Pandoc && s.Export.PandocPath == ""
}

func (s *Server) exportDownload(w http.ResponseWriter, r *http.Request) {
	if !s.sendKept(w, auth.UserFrom(r.Context()), r.PathValue("eng"), r.PathValue("tok")) {
		http.NotFound(w, r)
	}
}

// sendKept sends the file of u's export tok under eng, which waits in memory.
// It is false, with nothing written, when there is none.
func (s *Server) sendKept(w http.ResponseWriter, u config.User, eng, tok string) bool {
	res, ok := s.exports.get(u.Username, eng, tok)
	if !ok || s.noEngagement(eng) {
		return false
	}
	sendFile(w, res)
	return true
}

// sendFile sends an export kept in memory.
func sendFile(w http.ResponseWriter, res export.Result) {
	fileHeader(w, res)
	w.Write(res.Data)
}

// fileHeader sets the headers of an export's download.
func fileHeader(w http.ResponseWriter, res export.Result) {
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(res.Filename, `"`, "")))
	w.Header().Set("Cache-Control", "no-store")
	// opened in the browser (an HTML file), it runs nothing as YARS
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self'")
}

// exportLimit is the time limit of an export made in its request.
func (s *Server) exportLimit() time.Duration {
	if s.Export != nil && s.Export.Timeout > 0 {
		return s.Export.Timeout
	}
	return 120 * time.Second // export.Runner's default
}

// liftDeadline lets an export outlive the server's write timeout.
func (s *Server) liftDeadline(w http.ResponseWriter) {
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.exportLimit() + 30*time.Second))
}

func (s *Server) exportRun(w http.ResponseWriter, r *http.Request) {
	s.liftDeadline(w)
	r.ParseForm()
	p, err := s.exportPage(r, r.PostForm)
	if err != nil {
		s.fail(w, err)
		return
	}
	fail := func(status int, msg string) {
		p.Error = msg
		s.renderStatus(w, status, "export.html", p)
	}
	if dl := r.PostForm.Get("download"); dl != "" {
		i := slices.IndexFunc(downloads, func(d builtin) bool { return d.ID == dl })
		if i < 0 || s.downloadOff(downloads[i]) {
			fail(http.StatusBadRequest, "unknown download "+dl)
			return
		}
		d := downloads[i]
		refs, wd, msg := s.pickedReport(p.Eng.ID, ticksOf(r.PostForm))
		if msg == "" && d.Data {
			msg = noAppendix(export.Exporter{Name: d.Name, Type: "data"}, wd)
		}
		if msg != "" {
			fail(http.StatusBadRequest, msg)
			return
		}
		if d.Pandoc { // made in the background: the page shows it
			s.queueJob(w, r, p, jobWork{name: d.Name, dest: "download:" + dl, pdf: dl == "pdf", build: s.downloadJob(p.User, p.Eng.ID, dl, ticks{dirsOf(refs), dirsOf(wd)})}, fail)
			return
		}
		if dl == "full" {
			s.downloadFull(w, r, p, refs, wd, fail)
			return
		}
		began := time.Now()
		res, err := s.download(r.Context(), dl, p.Eng, refs, wd, func() { s.liftDeadline(w) })
		s.recordFile(p.User, p.Eng.ID, "download:"+dl, refs, len(wd), err, began)
		if err != nil {
			fail(http.StatusInternalServerError, "export failed: "+err.Error())
			return
		}
		sendFile(w, res)
		return
	}
	ex, ok := findExporter(p.ExportV.exporters, r.PostForm.Get("dest"))
	if !ok {
		fail(http.StatusBadRequest, "choose a destination")
		return
	}
	if !p.ExportV.CanSend {
		fail(http.StatusForbidden, store.ErrArchived.Error())
		return
	}
	t := ticksOf(r.PostForm)
	// all of them, and none that went back since the page was opened
	if n := p.ExportV.Pickable; ex.Service() && p.ExportV.Ticked == n && len(t.Findings) == n {
		t.Findings = s.fitting(p.User, p.Eng.ID, t.Findings, ex.Statuses)
	}
	refs, wd, msg := s.pickedTicks(p.Eng.ID, t, ex.Statuses)
	if msg == "" {
		msg = noAppendix(ex, wd)
	}
	if msg != "" {
		fail(http.StatusBadRequest, msg)
		return
	}
	if msg := s.maySend(p.User, p.Eng.ID, refs); msg != "" {
		fail(http.StatusForbidden, msg)
		return
	}
	if ex.Type == "pandoc" { // made in the background: the page shows it
		s.queueJob(w, r, p, jobWork{name: ex.Name, dest: ex.ID, pdf: ex.PDF(), build: s.sendJob(p.User, p.Eng.ID, ex, ticks{dirsOf(refs), dirsOf(wd)}, nil)}, fail)
		return
	}
	s.sendAndShow(w, r, p, ex, refs, wd, false)
}

// zipSlot waits for one of the export workers: the ZIPs count among the
// exports running at once.
func (s *Server) zipSlot(ctx context.Context) (release func(), err error) {
	if s.Export == nil {
		return func() {}, nil
	}
	return s.Export.Slot(ctx)
}

// download makes one of the built-in files but the full ZIP (buildFull). The
// ZIP first waits, at most exportLimit, for an export worker: waited is called
// after that, so the caller can give the answer its whole time again.
func (s *Server) download(ctx context.Context, id string, eng store.Engagement, refs, wd []store.FindingRef, waited func()) (export.Result, error) {
	in := s.exportInput(eng, refs, wd)
	switch id {
	case "pdf", "docx", "csv", "json", "sarif":
		if s.Export == nil {
			return export.Result{}, errors.New("exporting is not set up on this server")
		}
		typ := "pandoc"
		if slices.Contains(export.DataFormats, id) {
			typ = "data"
		}
		return s.Export.Run(ctx, export.Exporter{ID: id, Name: id, Type: typ, Format: id}, in)
	case "zip":
		wait, cancel := context.WithTimeout(ctx, s.exportLimit())
		defer cancel()
		release, err := s.zipSlot(wait)
		if err != nil {
			return export.Result{}, err
		}
		defer release()
		waited()
		return export.HTMLZip(in)
	}
	return export.Result{}, fmt.Errorf("unknown download %q", id)
}

// ctxWriter writes to w until ctx ends, so a copy does not outlive the request
// it is for.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c ctxWriter) Write(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, errors.New("export cancelled")
	}
	return c.w.Write(p)
}

// buildFull writes the engagement's Full ZIP to f. It first waits, at most
// exportLimit, for an export worker and the engagement's lock: waited is called
// after that. The build has no time limit, as the evidence can be gigabytes; it
// keeps the worker, so it ends with ctx.
func (s *Server) buildFull(ctx context.Context, f *os.File, eng store.Engagement, refs, wd []store.FindingRef, waited func()) (export.Result, error) {
	wait, cancel := context.WithTimeout(ctx, s.exportLimit())
	defer cancel()
	release, err := s.zipSlot(wait)
	if err != nil {
		return export.Result{}, err
	}
	defer release()
	repo, err := s.Store.EngRepo(eng.ID)
	if err != nil {
		return export.Result{}, err
	}
	// one moment of the repository: a save waits, as for a backup. A
	// purge may hold the lock for hours, so this wait ends with the request or
	// its time: it keeps an export worker
	lock := func() (func(), error) {
		unlock, err := s.Store.LockEngagementContext(wait, eng.ID)
		switch {
		case err != nil && ctx.Err() != nil:
			return nil, errors.New("export not started: cancelled")
		case err != nil:
			return nil, errors.New("export not started: the engagement is busy")
		}
		waited()
		return unlock, nil
	}
	state := func() ([]byte, error) { return s.Store.ZipState(eng.ID) }
	open := func(p store.Pointer) (io.ReadCloser, error) { return s.Store.OpenPointer(eng.ID, p) }
	return export.FullZip(ctxWriter{ctx, f}, s.exportInput(eng, refs, wd), repo.Dir, lock, state, open)
}

// downloadFull answers with the Full ZIP. It is built whole first, in a
// temporary file of the server's own (0600, in TMPDIR): a build that fails is
// an error page, never a broken download. It is then sent without the export
// worker and the lock, which a slow client would keep.
func (s *Server) downloadFull(w http.ResponseWriter, r *http.Request, p *page, refs, wd []store.FindingRef, fail func(status int, msg string)) {
	began := time.Now()
	var res export.Result
	var n int64
	f, err := os.CreateTemp("", "yars-full-*.zip")
	if err == nil {
		defer func() { f.Close(); os.Remove(f.Name()) }()
		res, err = s.buildFull(r.Context(), f, p.Eng, refs, wd, func() { clearDeadlines(w) })
	}
	if err == nil {
		n, err = f.Seek(0, io.SeekCurrent) // its size
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	s.recordFile(p.User, p.Eng.ID, "download:full", refs, len(wd), err, began)
	if err != nil {
		s.liftDeadline(w)
		fail(http.StatusInternalServerError, "export failed: "+err.Error())
		return
	}
	fileHeader(w, res)
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	if err := sendBuilt(w, f, s.uploadIdleTime()); err != nil {
		// as a backup's: broken rather than silently short
		s.log().Warn("export: the download ended part way", "eng", p.Eng.ID, "user", p.User.Username, "err", err)
		panic(http.ErrAbortHandler)
	}
}
