package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/events"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// sendItem is what became of one finding in a send (stored as JSON in the
// export history).
type sendItem struct {
	ID     string `json:"id"`
	Dir    string `json:"dir"`
	Author string `json:"author"`
	SentAs string `json:"sent_as"` // the author (own key), "server" or "" (a file)
	OK     bool   `json:"ok"`
	Marked bool   `json:"marked"`
	Error  string `json:"error,omitempty"` // why it is not sent, or not marked
	URL    string `json:"url,omitempty"`
	Action string `json:"action,omitempty"` // created | updated (a page or issue)
	// Retried: a failed finding sent again by a later send, never twice
	Retried bool `json:"retried,omitempty"`
}

// retryable: failed and not sent again since.
func (it sendItem) retryable() bool { return !it.OK && !it.Retried }

// sendResult is a send as the result panel shows it.
type sendResult struct {
	Dest, State        string // ok | partial | failed
	Items              []sendItem
	Sent, Total        int
	Marked             int
	Download, Filename string
	RetryURL           string
	ServerURL          string // sends a failed finding again with the server's key ("" without one)
	Renew              string // where the viewer renews their key for the service
	Viewer             string
}

// senderKey is the author's own key for service (a destination's KeyName:
// the service at one host) when they keep one ("user:token", or a token
// alone: a personal access token of a self-hosted service, and on Atlassian's
// Cloud used with their e-mail or name), otherwise nil: the server's key. sentAs
// names whose key it is. Only an author who keeps no key is sent with the
// server's: a key that is stored and cannot be read gives failed, the reason
// the finding is not sent (the sender may then pick the server's key).
func (s *Server) senderKey(author, service string) (creds *export.Creds, sentAs, failed string) {
	d := s.Store.DB()
	_, host, bound := strings.Cut(service, "@")
	if d == nil || author == "" || !bound {
		return nil, "server", ""
	}
	enc, ok, err := d.Connection(author, service)
	if err != nil {
		return nil, author, author + ": personal key not read"
	}
	if !ok {
		return nil, "server", ""
	}
	key := ""
	if box, err := s.secrets(); err == nil {
		key, _ = box.Decrypt(enc)
	}
	if key == "" {
		return nil, author, author + ": personal key unreadable"
	}
	if user, tok, found := strings.Cut(key, ":"); found && user != "" && tok != "" {
		return &export.Creds{User: user, Token: tok}, author, ""
	}
	if !export.Cloud(host) {
		return &export.Creds{Token: key}, author, ""
	}
	login := author
	if u, ok, _ := d.User(author); ok && u.Email != "" {
		login = u.Email
	}
	return &export.Creds{User: login, Token: key}, author, ""
}

// send delivers refs to a destination (deliver) and keeps a file it made for
// its download. It returns the history id and the file's download token (""
// for none).
func (s *Server) send(ctx context.Context, u config.User, eng store.Engagement, ex export.Exporter, refs, wd []store.FindingRef, serverKey bool) (int64, string) {
	f, err := s.deliver(ctx, u, eng, ex, refs, wd, serverKey)
	if err != nil || f.sent != nil {
		return f.row, ""
	}
	return f.row, s.keepExport(u.Username, eng.ID, f)
}

// deliver sends refs to a destination: a service gets each finding with its
// author's key (the server's with serverKey), updating the page or issue it
// became before; a file destination makes one file, which lists the withdrawn
// findings wd (a service has no place for them: noAppendix). Findings that
// arrived are marked reported when the destination says so, but none that changed
// since it was read for the send. A service can take minutes for many findings,
// so each is read again when its turn comes (sendable), and one that may not
// leave any more is not sent. It returns the
// history row with the file, or with how many findings a service got, and why
// the file was not made. A file a stop of the server cut off (a job's) is no
// failure of the account's: nothing is marked or recorded, and the error is
// errStopping. A stop ends a job's send to a service after the finding being
// sent (pastStop): what arrived is marked and recorded.
func (s *Server) deliver(ctx context.Context, u config.User, eng store.Engagement, ex export.Exporter, refs, wd []store.FindingRef, serverKey bool) (madeFile, error) {
	began := time.Now()
	items := make([]sendItem, len(refs))
	for i, ref := range refs {
		items[i] = sendItem{ID: ref.F.Meta.ID, Dir: ref.Dir, Author: ref.F.Meta.Author}
	}
	refs = slices.Clone(refs)          // as each is sent
	files := make([]string, len(refs)) // its attachments then (store.AttachmentsHash)
	readFiles := func(i int) {
		var err error
		if files[i], err = s.Store.AttachmentsHash(eng.ID, refs[i].Dir); err != nil { // the text is compared all the same
			s.log().Error("export: the attachments of a finding are not listed", "eng", eng.ID, "finding", refs[i].F.Meta.ID, "err", err)
		}
	}
	var out madeFile
	var fileErr error
	d := s.Store.DB()
	if ex.Service() {
		out.sent = &sentCount{total: len(refs)}
		pause := false    // the service asked for one: more requests only make it longer
		noStatus := false // Jira gave none: another read could take as long
		for i, ref := range refs {
			if stopping(ctx) {
				items[i].Error = "not sent: the server stopped"
				continue
			}
			if pause {
				items[i].Error = "not sent: the service asked for a pause"
				continue
			}
			now, msg := s.sendable(u, eng.ID, ref.Dir, ex.Statuses)
			if msg != "" {
				items[i].Error = "not sent: " + msg
				continue
			}
			ref, refs[i] = now, now
			readFiles(i)
			fid := ref.F.Meta.ID
			in := s.exportInput(eng, refs[i:i+1], nil)
			in.SkipStatus = noStatus
			row := func(it export.Item) db.ExportRemote {
				return db.ExportRemote{Destination: ex.ID, Eng: eng.ID, Finding: fid, Target: ex.Target(), RemoteID: it.Remote.ID, Version: it.Remote.Version, URL: it.URL}
			}
			if serverKey {
				items[i].SentAs = "server"
			} else {
				var failed string
				if in.Creds, items[i].SentAs, failed = s.senderKey(ref.F.Meta.Author, ex.KeyName()); failed != "" {
					// nothing reaches the service: not with the server's login either
					s.log().Warn("export: a personal key can't be read; the finding is not sent", "user", ref.F.Meta.Author, "eng", eng.ID, "finding", fid, "destination", ex.ID)
					items[i].Error = failed
					continue
				}
			}
			if d != nil {
				if rm, ok, err := d.ExportRemote(ex.ID, eng.ID, fid); err == nil && ok && rm.Target == ex.Target() {
					in.Known = map[string]export.Remote{fid: {ID: rm.RemoteID, Version: rm.Version}}
				}
				if ex.Type == "jira" {
					in.Files = d.ExportFiles(ex.ID, ex.Target(), eng.ID)
					// stored again after the run, which logs why it is not
					in.Sent = func(it export.Item) { _ = d.SetExportRemote(row(it)) }
				}
			}
			run, cancel := s.pastStop(ctx)
			res, err := s.Export.Run(run, ex, in)
			cancel()
			noStatus = noStatus || res.StatusFailed
			if err != nil {
				items[i].Error, pause = err.Error(), export.TooMany(err)
			} else {
				items[i].OK, items[i].URL = true, res.URL
				out.sent.ok++
			}
			// also the page a failed send made: the next send fills it
			if len(res.Items) == 1 && res.Items[0].Remote.ID != "" {
				it := res.Items[0]
				if err == nil {
					items[i].Action = it.Action
				}
				if d != nil {
					rm := row(it)
					if err := d.SetExportRemote(rm); err != nil {
						s.log().Error("export: the page or issue a finding became is not remembered", "eng", eng.ID, "finding", fid, "destination", ex.ID, "err", err)
					} else if ex.Type == "jira" {
						if it.Status.Name != "" {
							rm.Status, rm.StatusCat, rm.StatusRead = it.Status.Name, it.Status.Category, time.Now().UTC().Format(time.RFC3339)
							if _, err := d.SetExportStatus(rm); err != nil {
								s.log().Error("export: an issue's status is not stored", "eng", eng.ID, "finding", fid, "destination", ex.ID, "err", err)
							}
						}
						// also without a new status: the page shows the newest send's issue
						s.Events.Publish(events.Event{Eng: eng.ID, Fid: fid, Kind: events.Tracker})
					}
				}
			}
		}
	} else {
		for i := range refs {
			readFiles(i)
		}
		res, err := s.Export.Run(ctx, ex, s.exportInput(eng, refs, wd))
		if err != nil && stopping(ctx) {
			return madeFile{}, errStopping
		}
		for i := range items {
			if err != nil {
				items[i].Error = err.Error()
			} else {
				items[i].OK = true
			}
		}
		out.Result, fileErr = res, err
	}
	if ex.Marks() {
		for i, ref := range refs {
			if !items[i].OK || ref.F.Meta.Status != "complete" {
				continue
			}
			if err := s.Store.MarkExported(eng.ID, ref.Dir, ex.Name, ref.Full, files[i], u); err != nil {
				s.log().Error("export: a finding is not marked reported", "eng", eng.ID, "finding", ref.F.Meta.ID, "user", u.Username, "err", err)
				items[i].Error = "not marked reported"
				if d := (*workflow.Denied)(nil); errors.As(err, &d) || errors.Is(err, store.ErrArchived) { // else the log says it
					items[i].Error += ": " + err.Error()
				}
				continue
			}
			items[i].Marked = true
		}
	}
	out.row = s.record(u, eng.ID, ex.ID, refs, len(wd), nil, items, began)
	return out, fileErr
}

// sendable reads a finding again right before it goes to a service, and asks what
// the press was asked (exportRun): u's account still opens and sends it, the
// engagement is not archived, and the finding has a status the destination takes.
// msg says what is not so.
func (s *Server) sendable(u config.User, engID, dir string, statuses []string) (ref store.FindingRef, msg string) {
	if s.Store.Archived(engID) {
		return ref, store.ErrArchived.Error()
	}
	now, err := s.jobUser(u, engID)
	if refused := jobRefusal(""); errors.As(err, &refused) {
		return ref, refused.Error()
	} else if err != nil {
		s.log().Error("export: the sender's account is not read", "eng", engID, "user", u.Username, "err", err)
		return ref, "your account could not be read"
	}
	refs, msg := s.picked(engID, []string{dir}, statuses)
	if msg == "" {
		msg = s.maySend(now, engID, refs)
	}
	if msg != "" {
		return ref, msg
	}
	return refs[0], ""
}

// record writes the export history, the audit line and the export's line in
// the service log (it began at began). items nil: a download, whose findings
// all share err. listed is how many withdrawn findings the report lists: the
// audit line alone says it, as they are not sent.
func (s *Server) record(u config.User, eng, dest string, refs []store.FindingRef, listed int, err error, items []sendItem, began time.Time) int64 {
	if items == nil {
		for _, ref := range refs {
			it := sendItem{ID: ref.F.Meta.ID, Dir: ref.Dir, Author: ref.F.Meta.Author, OK: err == nil}
			if err != nil {
				it.Error = err.Error()
			}
			items = append(items, it)
		}
	}
	// the log's line: counts, the destination's ID and the time. Never the
	// destination's name or why a finding failed (the destination's own
	// words: a page's title, the remote's answer); the history has those
	sent := 0
	for _, it := range items {
		if it.OK {
			sent++
		}
	}
	level := slog.LevelInfo
	if sent < len(items) || err != nil {
		level = slog.LevelWarn
	}
	s.log().Log(context.Background(), level, "export finished", "eng", eng, "user", u.Username, "destination", dest,
		"findings", len(items), "sent", sent, "failed", len(items)-sent, "ms", time.Since(began).Milliseconds())
	d := s.Store.DB()
	if d == nil {
		return 0
	}
	rec := db.ExportRecord{By: u.Username, Eng: eng, Destination: dest, OK: true}
	if err != nil { // a report without findings has no item that says it
		rec.OK, rec.Error = false, err.Error()
	}
	var sentAs []string
	for _, it := range items {
		if !it.OK {
			rec.OK = false
			if rec.Error == "" {
				rec.Error = it.Error
			}
		}
		if rec.URL == "" {
			rec.URL = it.URL
		}
		if it.SentAs != "" && !slices.Contains(sentAs, it.SentAs) {
			sentAs = append(sentAs, it.SentAs)
		}
	}
	rec.SentAs = strings.Join(sentAs, ", ")
	b, _ := json.Marshal(items)
	rec.Findings = string(b)
	id, derr := d.AddExport(rec)
	if derr != nil {
		s.log().Error("export: the history entry is not written", "eng", eng, "user", u.Username, "err", derr)
	}
	detail := fmt.Sprintf("%s, %d findings", strings.TrimPrefix(dest, "download:"), len(refs))
	if listed > 0 {
		detail += fmt.Sprintf(", %d withdrawn", listed)
	}
	s.audit(u.Username, "export", eng, detail)
	if !strings.HasPrefix(dest, "download:") { // sent to a destination
		ev := store.Event{Kind: store.EventExport, Actor: u.Username, Token: u.Token, Eng: eng, Destination: dest, OK: rec.OK, Error: rec.Error, URL: rec.URL}
		for _, it := range items {
			ev.Findings = append(ev.Findings, it.ID)
		}
		s.Store.Emit(ev)
	}
	return id
}

// sendAndShow sends and shows the result page (a redirect, so reloading
// it never sends again).
func (s *Server) sendAndShow(w http.ResponseWriter, r *http.Request, p *page, ex export.Exporter, refs, wd []store.FindingRef, serverKey bool) {
	if ex.Service() {
		clearDeadlines(w) // each finding has exportLimit, and there can be many
	}
	id, tok := s.send(r.Context(), p.User, p.Eng, ex, refs, wd, serverKey)
	to := "/e/" + p.Eng.ID + "/export?sent=" + strconv.FormatInt(id, 10)
	if tok != "" {
		to += "&dl=" + tok
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// exportRetry sends a failed send's failed findings again. The history has no
// withdrawn findings, so the file lists none.
func (s *Server) exportRetry(w http.ResponseWriter, r *http.Request) { s.resend(w, r, false) }

// exportServerKey sends one failed finding of a send again with the
// server's key (form value dir).
func (s *Server) exportServerKey(w http.ResponseWriter, r *http.Request) { s.resend(w, r, true) }

func (s *Server) resend(w http.ResponseWriter, r *http.Request, serverKey bool) {
	s.liftDeadline(w)
	r.ParseForm()
	p, err := s.exportPage(r, nil)
	if err != nil {
		s.fail(w, err)
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	rec, ok, err := s.Store.DB().Export(id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok || rec.Eng != p.Eng.ID {
		http.NotFound(w, r)
		return
	}
	fail := func(status int, msg string) {
		p.Error = msg
		s.renderStatus(w, status, "export.html", p)
	}
	ex, found := findExporter(p.ExportV.exporters, rec.Destination)
	switch {
	case rec.OK || !found || (serverKey && !ex.Service()):
		fail(http.StatusBadRequest, "nothing to retry")
		return
	case !p.ExportV.CanSend:
		fail(http.StatusForbidden, store.ErrArchived.Error())
		return
	}
	var dirs []string
	items := itemsOf(rec)
	for i, it := range items {
		if it.retryable() && (!serverKey || it.Dir == r.PostForm.Get("dir")) {
			dirs = append(dirs, it.Dir)
			items[i].Retried = true
		}
	}
	if len(dirs) == 0 {
		fail(http.StatusBadRequest, "nothing to retry")
		return
	}
	refs, msg := s.picked(p.Eng.ID, dirs, ex.Statuses)
	if msg != "" {
		fail(http.StatusBadRequest, msg)
		return
	}
	// before the claim: a refused sender leaves the retry to the author
	if msg := s.maySend(p.User, p.Eng.ID, refs); msg != "" {
		fail(http.StatusForbidden, msg)
		return
	}
	b, _ := json.Marshal(items)
	// what pandoc makes is made in the background, and its job claims the
	// findings when it leaves the queue (sendJob): a job refused there, one the
	// server's stop ends, and one a crash ends while it waits leave the failed
	// send its Retry
	if ex.Type == "pandoc" {
		claim := &retryClaim{id: rec.ID, old: rec.Findings, claimed: string(b)}
		s.queueJob(w, r, p, jobWork{name: ex.Name, dest: ex.ID, pdf: ex.PDF(), build: s.sendJob(p.User, p.Eng.ID, ex, ticks{Findings: dirs}, claim)}, fail)
		return
	}
	// claim them first: a second click or another user finds them retried
	if ok, err := s.Store.DB().SwapExportFindings(rec.ID, rec.Findings, string(b)); err != nil || !ok {
		if err != nil {
			s.fail(w, err)
		} else {
			fail(http.StatusConflict, "already retried")
		}
		return
	}
	s.sendAndShow(w, r, p, ex, refs, nil, serverKey)
}
