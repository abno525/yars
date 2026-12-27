package web

import (
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/store"
)

// attachView is the attachment strip of a section editor and the Attachments
// panel of the finding page and of the Report tab.
type attachView struct {
	UploadURL string // POST adds a file; GET answers the Attachments panel
	Max       int64  // the largest file an upload takes, in bytes
	Accept    string // what Add file offers
	Live      bool   // the panel refreshes itself: its page has the event stream
	OutOfBand bool   // the panel is sent beside a section's answer
	Pictures  bool   // only pictures: the page refuses any other file at once
	Items     []attachItem
}

// attachAccept are the files Add file offers for a finding.
const attachAccept = "image/*,text/*,.pdf,.pcap,.pcapng,.zip,.mp4,.mov,.webm"

type attachItem struct {
	Name, URL, Size, Kind string
	Src                   string // URL with the file's version, for <img>
	Image                 bool
	Evidence, Purged      bool   // kept outside git; its bytes are gone
	Insert                string // the Markdown to insert
	RedactURL             string
	HasOriginal           bool   // an earlier version is in git history
	PurgeURL              string // a director's Purge, of the evidence or of that version
	DeleteURL             string // "": the viewer changes nothing here
	Kept                  string // why Delete is off
}

// attachVer tells versions of an attachment apart: a redacted copy gets a
// new image URL, so a page that showed the original does not reuse it.
func attachVer(a store.Attachment) string {
	return strconv.FormatInt(a.ModTime.UnixNano(), 36)
}

func (s *Server) routesAttach(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/f/{fid}/attachments", s.attachmentsPanel)
	mux.HandleFunc("GET /e/{eng}/f/{fid}/attachments/{name}", s.attachmentGet)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/attachments", s.attachmentAdd)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/attachments/{name}/redact", s.attachmentRedact)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/attachments/{name}/delete", s.attachmentDelete)
	mux.HandleFunc("GET /e/{eng}/f/{fid}/attachments/{name}/purge", s.purgePage)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/attachments/{name}/purge", s.purgePost)
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", (n+512)>>10)
	}
	return fmt.Sprintf("%d B", n)
}

// attachMD is the Markdown that shows (image) or links (text) a file, as
// MCP's add_attachment answers it.
func attachMD(name string, image bool) string { return store.AttachmentMD(name, image) }

// attachMax is the largest file an upload takes, in bytes.
func (s *Server) attachMax() int64 { return max(s.Store.EvidenceMax(), store.MaxAttachment) }

func (s *Server) attachFor(r *http.Request, ref store.FindingRef) (*attachView, error) {
	base := findingURL(ref.EngID, ref.Dir) + "/attachments"
	v := &attachView{UploadURL: base, Max: s.attachMax(), Accept: attachAccept, Live: true}
	as, err := s.Store.AttachmentsOf(ref)
	if err != nil {
		return nil, err
	}
	purge, edit := s.canPurge(r, ref.EngID), !s.locked(r, ref)
	kept := map[string]string{}
	if edit {
		if kept, err = s.Store.KeptAttachments(ref, as); err != nil {
			return nil, err
		}
	}
	for _, a := range as {
		it := attachItemOf(base, a)
		if purge && (a.Evidence && !a.Purged || a.HasOriginal) {
			it.PurgeURL = purgeURL(ref, a.Name)
		}
		if edit {
			it.deletable(kept[a.Name])
		}
		v.Items = append(v.Items, it)
	}
	return v, nil
}

// deletable gives the item its Delete; why is the store's reason against it.
func (it *attachItem) deletable(why string) {
	it.DeleteURL = it.URL + "/delete"
	if why != "" {
		it.Kept = strings.ToUpper(why[:1]) + why[1:]
	}
}

// attachItemOf is the item of a, whose route is under base, without a Purge.
func attachItemOf(base string, a store.Attachment) attachItem {
	it := attachItem{Name: a.Name, URL: base + "/" + a.Name, Size: humanSize(a.Size), Image: a.Image, Evidence: a.Evidence, Purged: a.Purged, Insert: attachMD(a.Name, a.Image), HasOriginal: a.HasOriginal}
	if a.Purged {
		it.Size = "—"
	}
	it.Src = it.URL + "?v=" + attachVer(a)
	if it.Kind = strings.ToUpper(strings.TrimPrefix(path.Ext(a.Name), ".")); it.Kind == "" {
		it.Kind = "FILE"
	}
	if !a.Evidence {
		it.RedactURL = it.URL + "/redact"
	}
	return it
}

// attachmentsPanel answers the finding page's Attachments panel alone (live
// refreshes).
func (s *Server) attachmentsPanel(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	v, err := s.attachFor(r, ref)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "finding.html", "attachments_panel", v)
}

// linkAttachments points the relative attachment links of a finding's
// rendered Markdown at the attachment route; images get their version. The
// engagement and the folder are written into src= and href= as they are, so
// a ref whose names are not plain ones (store.ValidID) changes nothing.
func (s *Server) linkAttachments(h template.HTML, ref store.FindingRef) template.HTML {
	if !strings.Contains(string(h), `="attachments/`) || !store.ValidID(ref.EngID) || !store.ValidID(ref.Dir) {
		return h
	}
	as, _ := s.Store.AttachmentsOf(ref) // unread: linked without a version
	return linkFiles(h, findingURL(ref.EngID, ref.Dir)+"/attachments/", as)
}

// linkFiles points the relative attachment links of h at base, the images of
// as with their version. base and the names are written as they are.
func linkFiles(h template.HTML, base string, as []store.Attachment) template.HTML {
	out := string(h)
	for _, a := range as {
		if a.Image {
			out = strings.ReplaceAll(out, `src="attachments/`+a.Name+`"`, `src="`+base+a.Name+`?v=`+attachVer(a)+`"`)
		}
	}
	out = strings.ReplaceAll(out, `src="attachments/`, `src="`+base)
	return template.HTML(strings.ReplaceAll(out, `href="attachments/`, `href="`+base))
}

// attachmentGet serves an attachment: evidence as a download, everything else
// as sendAttachment does.
func (s *Server) attachmentGet(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	f, a, err := s.Store.OpenEvidence(ref.EngID, ref.Dir, r.PathValue("name"), auth.UserFrom(r.Context()))
	if err == nil {
		defer f.Close()
		s.sendEvidence(w, r, f, a)
		return
	}
	if !errors.Is(err, store.ErrNotEvidence) {
		s.fail(w, err)
		return
	}
	b, err := s.Store.ReadAttachment(ref.EngID, ref.Dir, "attachments/"+r.PathValue("name"))
	if err != nil {
		s.fail(w, err)
		return
	}
	sendAttachment(w, b)
}

// sendAttachment sends a file of git: an image as itself, everything else as
// plain text in a sandbox, never sniffed. X-Yars-Version is the version of the
// bytes sent, for a redaction made on them (attachmentRedact).
func sendAttachment(w http.ResponseWriter, b []byte) {
	t := store.AttachmentType(b)
	if !strings.HasPrefix(t, "image/") {
		t = "text/plain; charset=utf-8"
	}
	h := w.Header()
	h.Set("Content-Type", t)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self'")
	h.Set("Cache-Control", "private, no-cache")
	h.Set("X-Yars-Version", store.BodyHash(string(b)))
	w.Write(b)
}

// idleWriter is an answer under an idle deadline: each write moves the
// connection's write deadline ahead.
type idleWriter struct {
	http.ResponseWriter
	rc   *http.ResponseController
	idle time.Duration
}

func (i idleWriter) Write(p []byte) (int, error) {
	i.rc.SetWriteDeadline(time.Now().Add(i.idle)) // an error: not a net/http connection (tests)
	return i.ResponseWriter.Write(p)
}

// sendEvidence sends f, the bytes of evidence a, as a file to save: what is
// in it is never shown, nor its type told. The hash is the version, so a
// download that stopped goes on where it was. It is sent in small pieces,
// each with the idle time: a slow line is never cut, a client that takes
// nothing is.
func (s *Server) sendEvidence(w http.ResponseWriter, r *http.Request, f *os.File, a store.Attachment) {
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+a.Name+`"`) // the store lists no name with a quote
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Cache-Control", "private, no-cache")
	h.Set("ETag", `"`+a.SHA256+`"`)
	out := idleWriter{w, http.NewResponseController(w), s.uploadIdleTime()}
	http.ServeContent(out, r, a.Name, time.Time{}, f)
	out.rc.SetWriteDeadline(time.Now().Add(out.idle)) // the last of it is flushed after the handler
}

// upload reads the "file" field of a redaction's multipart request of at most
// the attachment limit (plus room for the form).
func upload(w http.ResponseWriter, r *http.Request) (string, []byte, int, error) {
	r.Body = http.MaxBytesReader(w, r.Body, store.MaxAttachment+64<<10)
	f, fh, err := r.FormFile("file")
	if err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			return "", nil, http.StatusRequestEntityTooLarge, store.ErrTooLarge
		}
		return "", nil, http.StatusBadRequest, errNoFile
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, store.MaxAttachment+1))
	if err != nil {
		return "", nil, http.StatusBadRequest, err
	}
	if len(b) > store.MaxAttachment {
		return "", nil, http.StatusRequestEntityTooLarge, store.ErrTooLarge
	}
	return fh.Filename, b, 0, nil
}

// defaultUploadIdle is how long the client of an upload may send nothing, and
// that of evidence's or a Full ZIP's download take nothing, before it is cut.
const defaultUploadIdle = 2 * time.Minute

func (s *Server) uploadIdleTime() time.Duration {
	if s.uploadIdle > 0 {
		return s.uploadIdle
	}
	return defaultUploadIdle
}

// idleBody is a request's body under an idle deadline: each read moves the
// connection's read deadline ahead.
type idleBody struct {
	io.ReadCloser
	rc   *http.ResponseController
	idle time.Duration
}

func (b idleBody) Read(p []byte) (int, error) {
	b.rc.SetReadDeadline(time.Now().Add(b.idle)) // an error: not a net/http connection (tests)
	return b.ReadCloser.Read(p)
}

// limitUpload puts an upload's body under a cap of limit bytes and the idle
// time, in place of the server's timeouts, which a large file outlasts.
func (s *Server) limitUpload(w http.ResponseWriter, r *http.Request, limit int64) {
	clearDeadlines(w)
	r.Body = http.MaxBytesReader(w, idleBody{r.Body, http.NewResponseController(w), s.uploadIdleTime()}, limit)
}

// dropBody reads what is left of an upload's body, up to its cap, and gives
// the answer the idle time. A browser sends the whole file before it reads an
// answer: with the rest unread the connection closes under it, and the page
// says so in place of the reason.
func (s *Server) dropBody(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.uploadIdleTime()))
}

// errNoFile is an upload without a file.
var errNoFile = errors.New("no file")

// bodyError is a failed read of a request's body: the store wraps it as it
// wraps one of the disk, and only the disk's is the server's fault.
type bodyError struct{ error }

func (e bodyError) Unwrap() error { return e.error }

// partBody is a part of a multipart request whose failed reads are bodyErrors.
type partBody struct{ io.Reader }

func (p partBody) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if err != nil && err != io.EOF {
		err = bodyError{err}
	}
	return n, err
}

// filePart is the "file" part of a multipart request of at most limit bytes,
// read as a stream. Each read moves the read deadline ahead: a slow line is
// never cut, a client that sends nothing for the idle time is.
func (s *Server) filePart(w http.ResponseWriter, r *http.Request, limit int64) (name string, body io.Reader, err error) {
	s.limitUpload(w, r, limit)
	mr, err := r.MultipartReader() // FormFile would write the file to TMPDIR first
	if err != nil {
		return "", nil, errNoFile
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF { // the end of the form; a body cut off has it wrapped
			return "", nil, errNoFile
		}
		if err != nil {
			return "", nil, bodyError{err}
		}
		if part.FormName() == "file" && part.FileName() != "" {
			return part.FileName(), partBody{part}, nil
		}
	}
}

// attachFail answers a refused upload: too large 413, wrong type 415, a body
// without a whole file 400, and what the gates would answer now (still).
func (s *Server) attachFail(w http.ResponseWriter, err error) {
	s.attachFailAs(w, err, "internal error")
}

// redactFail answers a refused redaction, and one the server could not make:
// the person has to know that nothing is hidden.
func (s *Server) redactFail(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrConflict) {
		http.Error(w, "Changed since opened", http.StatusConflict)
		return
	}
	s.attachFailAs(w, err, "Not redacted: the original is still there")
}

// attachFailAs is attachFail with the words for a failure of the server.
func (s *Server) attachFailAs(w http.ResponseWriter, err error, words string) {
	var big *http.MaxBytesError
	var broken bodyError
	switch {
	case signedOut(w, err):
	case errors.Is(err, store.ErrEvidenceTooLarge), errors.As(err, &big):
		http.Error(w, fmt.Sprintf("Larger than %d MB", s.Store.EvidenceMax()>>20), http.StatusRequestEntityTooLarge)
	case errors.Is(err, store.ErrTooLarge):
		http.Error(w, "Larger than 10 MB", http.StatusRequestEntityTooLarge)
	case errors.Is(err, errNoFile):
		http.Error(w, errNoFile.Error(), http.StatusBadRequest)
	case errors.As(err, &broken):
		http.Error(w, "the request could not be read", http.StatusBadRequest)
	case errors.Is(err, store.ErrInvalidValue):
		http.Error(w, store.Refusal(err), http.StatusUnsupportedMediaType)
	default:
		s.failAs(w, err, words)
	}
}

// takeUpload is upload with its refusals answered.
func (s *Server) takeUpload(w http.ResponseWriter, r *http.Request) (name string, data []byte, ok bool) {
	name, data, code, err := upload(w, r)
	switch {
	case err == nil:
		return name, data, true
	case code == http.StatusRequestEntityTooLarge:
		s.attachFail(w, err)
	default:
		http.Error(w, err.Error(), code)
	}
	return "", nil, false
}

// attachmentAdd stores an uploaded file, read as a stream, and answers with
// the new strip; X-Yars-Name and X-Yars-Insert say what to put into the text.
// The account is read again once the file is there: no timeout bounds how
// long that takes.
func (s *Server) attachmentAdd(w http.ResponseWriter, r *http.Request) {
	limit := s.attachMax() + 64<<10 // room for the form
	ref, ok := s.editRef(w, r)
	if !ok { // its short answer goes out when the handler ends
		s.limitUpload(w, r, limit)
		s.dropBody(w, r)
		return
	}
	var got store.Added
	name, body, err := s.filePart(w, r, limit)
	if err == nil {
		got, err = s.Store.AddFileBy(ref.EngID, ref.Dir, name, body, func() (store.Actor, error) { return s.still(r, ref.EngID) })
	}
	s.dropBody(w, r)
	if err != nil {
		s.attachFail(w, err)
		return
	}
	v, err := s.attachFor(r, ref)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("X-Yars-Name", got.Name)
	w.Header().Set("X-Yars-Insert", attachMD(got.Name, got.Image))
	s.exec(w, "finding.html", "attach_strip", v)
}

// attachmentRedact replaces an image or a text with the redacted copy the
// browser made. base in the address is the version it was made on
// (X-Yars-Version): with another one stored by now the copy is refused, or it
// would put back what was masked since.
func (s *Server) attachmentRedact(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.editRef(w, r)
	if !ok {
		return
	}
	_, data, ok := s.takeUpload(w, r)
	if !ok {
		return
	}
	rd, err := s.Store.RedactAttachmentAt(ref.EngID, ref.Dir, r.PathValue("name"), r.URL.Query().Get("base"), data, auth.UserFrom(r.Context()))
	if err != nil {
		s.redactFail(w, err)
		return
	}
	v, err := s.attachFor(r, ref)
	if err != nil {
		s.fail(w, err)
		return
	}
	if left := s.unredacted(rd); left != "" {
		// a toast after the save; escaped, as a name may not be ASCII
		w.Header().Set("X-Yars-Unredacted", url.PathEscape(left))
	}
	s.exec(w, "finding.html", "attach_strip", v)
}

// attachmentDelete deletes a file and answers the Attachments panel.
func (s *Server) attachmentDelete(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.editRef(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteAttachment(ref.EngID, ref.Dir, r.PathValue("name"), auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	v, err := s.attachFor(r, ref)
	if err != nil {
		s.fail(w, err)
		return
	}
	fileDeleted(w, r)
	s.exec(w, "finding.html", "attachments_panel", v)
}

// fileDeleted names the deleted file for the page: the strips of its open
// editors have it still.
func fileDeleted(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Yars-Deleted", r.PathValue("name"))
}

// unredacted names the retests whose copy a redaction left holding an
// earlier version, by engagement name as the purge page does, and
// counts those the redactor cannot see: "not redacted in Retest 2
// (archived), rt3 (failed), 1 retest (no access)".
func (s *Server) unredacted(rd store.Redaction) string {
	var l []string
	for _, g := range []struct {
		ids []string
		why string
	}{{rd.Archived, "archived"}, {rd.Locked, "locked"}, {rd.Failed, "failed"}} {
		for _, id := range g.ids {
			n := id
			if e, err := s.Store.Engagement(id); err == nil && e.Name != "" {
				n = e.Name
			}
			l = append(l, n+" ("+g.why+")")
		}
	}
	if len(rd.Hidden) > 0 {
		l = append(l, plural(len(rd.Hidden), "retest")+" (no access)")
	}
	if rd.Unread {
		l = append(l, "the retests (not read)")
	}
	if len(l) == 0 {
		return ""
	}
	return "not redacted in " + strings.Join(l, ", ")
}
