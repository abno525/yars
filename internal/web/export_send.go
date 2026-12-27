package web

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/events"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

// sendResult is a send as the result panel shows it.
type sendResult struct {
	Dest, State        string // ok | partial | failed
	Items              []store.SentItem
	Sent, Total        int
	Marked             int
	Download, Filename string
	RetryURL           string
	ServerURL          string // sends a failed finding again with the server's key ("" without one)
	Renew              string // where the viewer renews their key for the service
	Viewer             string
}

// CanUseServerKey: it failed on its author's own key and goes again with the
// server's.
func (v *sendResult) CanUseServerKey(it store.SentItem) bool {
	return it.Retryable() && v.ServerURL != "" && it.SentAs != "" && it.SentAs != "server"
}

// CanRenew: it failed on the viewer's own key.
func (v *sendResult) CanRenew(it store.SentItem) bool {
	return !it.OK && v.Renew != "" && it.SentAs == v.Viewer
}

// HasChange and HasAction are the two columns that are there when a finding has
// something in them: a file changes nothing outside and leaves no button.
func (v *sendResult) HasChange() bool {
	return slices.ContainsFunc(v.Items, func(it store.SentItem) bool { return it.Action != "" })
}

func (v *sendResult) HasAction() bool {
	return slices.ContainsFunc(v.Items, func(it store.SentItem) bool { return it.URL != "" || v.CanUseServerKey(it) || v.CanRenew(it) })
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
// leave any more is not sent. One that another send has at this moment waits for
// that (sendLocks), and then updates what became of it, or is not sent when the
// other one marked it reported and ex takes only complete ones. It returns the
// history row with the file, or with how many findings a service got, and why
// the file was not made. A file a stop of the server cut off (a job's) is no
// failure of the account's: nothing is marked or recorded, and the error is
// errStopping. A stop ends a job's send to a service after the finding being
// sent (pastStop): what arrived is marked and recorded.
func (s *Server) deliver(ctx context.Context, u config.User, eng store.Engagement, ex export.Exporter, refs, wd []store.FindingRef, serverKey bool) (madeFile, error) {
	began := time.Now()
	items := make([]store.SentItem, len(refs))
	for i, ref := range refs {
		items[i] = store.SentItem{ID: ref.F.Meta.ID, Dir: ref.Dir, Author: ref.F.Meta.Author}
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
		one := func(i int, ref store.FindingRef) {
			if stopping(ctx) {
				items[i].Error = "not sent: the server stopped"
				return
			}
			if pause {
				items[i].Error = "not sent: the service asked for a pause"
				return
			}
			// before the finding is read: what the wait changed goes out
			release, free := s.sends.take(ctx, ex, eng.ID, ref.F.Meta.ID)
			if !free {
				items[i].Error = "not sent: another send of it was not done"
				if stopping(ctx) {
					items[i].Error = "not sent: the server stopped"
				}
				return
			}
			defer release()
			now, msg := s.sendable(u, eng.ID, ref.Dir, ex.Statuses)
			if msg != "" {
				items[i].Error = "not sent: " + msg
				return
			}
			ref, refs[i] = now, now
			readFiles(i)
			fid := ref.F.Meta.ID
			in := s.exportInput(eng, refs[i:i+1], nil)
			in.SkipStatus = noStatus
			if serverKey {
				items[i].SentAs = "server"
			} else {
				var failed string
				if in.Creds, items[i].SentAs, failed = s.senderKey(ref.F.Meta.Author, ex.KeyName()); failed != "" {
					// nothing reaches the service: not with the server's login either
					s.log().Warn("export: a personal key can't be read; the finding is not sent", "user", ref.F.Meta.Author, "eng", eng.ID, "finding", fid, "destination", ex.ID)
					items[i].Error = failed
					return
				}
			}
			if d != nil {
				if rm, ok, err := ex.Remembered(d, eng.ID, fid); err == nil && ok {
					in.Known = map[string]export.Remote{fid: rm}
				}
				if ex.Type == "jira" {
					in.Files = d.ExportFiles(ex.ID, ex.Target(), eng.ID)
					// stored again after the run, which logs why it is not
					in.Sent = func(it export.Item) { _ = d.SetExportRemote(ex.RemoteRow(eng.ID, fid, it)) }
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
				items[i].Note = it.Note()
				if err == nil {
					items[i].Action = it.Action
				}
				if d != nil {
					err, statusErr := ex.Remember(d, eng.ID, fid, it)
					if statusErr != nil {
						s.log().Error("export: an issue's status is not stored", "eng", eng.ID, "finding", fid, "destination", ex.ID, "err", statusErr)
					}
					if err != nil {
						s.log().Error("export: the page or issue a finding became is not remembered", "eng", eng.ID, "finding", fid, "destination", ex.ID, "err", err)
					} else if ex.Type == "jira" {
						// also without a new status: the page shows the newest send's issue
						s.Events.Publish(events.Event{Eng: eng.ID, Fid: fid, Kind: events.Tracker})
					}
				}
			}
		}
		for i, ref := range refs {
			one(i, ref)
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
				items[i].Error = store.NotMarked(err)
				continue
			}
			items[i].Marked = true
		}
	}
	out.row = s.record(store.Exported{By: u, Eng: eng.ID, Dest: ex.ID, Items: items, Withdrawn: len(wd)}, began)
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

// recordFile records a file of refs that lists listed withdrawn findings: a
// download, or an issued version. err is why there is none.
func (s *Server) recordFile(u config.User, eng, dest string, refs []store.FindingRef, listed int, err error, began time.Time) int64 {
	return s.record(store.Exported{By: u, Eng: eng, Dest: dest, Items: store.SentItems(refs, err), Withdrawn: listed, Err: err}, began)
}

// record records an export that began at began, and writes its line in the
// service log.
func (s *Server) record(x store.Exported, began time.Time) int64 {
	// counts, the destination's ID and the time. Never the destination's name
	// or why a finding failed (the destination's own words: a page's title, the
	// remote's answer); the history has those
	sent := 0
	for _, it := range x.Items {
		if it.OK {
			sent++
		}
	}
	level := slog.LevelInfo
	if sent < len(x.Items) || x.Err != nil {
		level = slog.LevelWarn
	}
	s.log().Log(context.Background(), level, "export finished", "eng", x.Eng, "user", x.By.Username, "destination", x.Dest,
		"findings", len(x.Items), "sent", sent, "failed", len(x.Items)-sent, "ms", time.Since(began).Milliseconds())
	return s.Store.RecordExport(x)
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
		if it.Retryable() && (!serverKey || it.Dir == r.PostForm.Get("dir")) {
			dirs = append(dirs, it.Dir)
			items[i].Retried = true
		}
	}
	if len(dirs) == 0 {
		fail(http.StatusBadRequest, "nothing to retry")
		return
	}
	refs, _, msg := s.pickedFor(ex, p.Eng.ID, ticks{Findings: dirs})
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
