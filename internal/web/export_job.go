package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

// What pandoc makes (a PDF, a Word report, the file of a pandoc destination) is
// made in the background, as a job: the press answers at once, the export page
// shows the job in a slot of its own and polls it while it runs, and the file
// waits there for its download as a sent file does. Jobs live in memory: a
// restart loses them. Every export over MCP is a job too (export_mcp.go), also a
// send to a service, which makes no file.

// a job's states, in order
const (
	jobQueued  = "queued"
	jobRunning = "running"
	jobReady   = "ready"
	jobFailed  = "failed"
)

// exportJobsAtOnce is how many jobs make a PDF at once (the runner's own PDF
// workers); the other PDFs wait in the queue. Another file takes seconds and
// waits for no PDF.
const exportJobsAtOnce = 2

// exportJobsMax is how many jobs the server holds queued or running; one
// account holds one.
const exportJobsMax = 8

// errStopping cancels the jobs when the server stops: a job it cut off is
// not the account's failure, and nothing of it is recorded.
var errStopping = errors.New("the server is stopping")

var (
	errJobMine  = errors.New("an export of yours is still being made")
	errJobsFull = errors.New("too many exports are being made; try again later")
)

// jobWork is what a job makes: the name its slot shows until the file is there,
// the destination as the history and the log have it, whether it is a PDF or a
// send to a service, and the work itself.
type jobWork struct {
	name, dest string
	pdf        bool
	service    bool
	build      func(context.Context) (madeFile, error)
}

// madeFile is a finished file with the row it has in the export history (0:
// none), or a finished send to a service, which has no file: sent then counts
// its findings. issued is the version of the report it was issued as, "" for a
// download.
type madeFile struct {
	export.Result
	row    int64
	sent   *sentCount
	issued string
}

// sentCount is how many of a send's findings arrived.
type sentCount struct{ ok, total int }

func (n sentCount) String() string { return fmt.Sprintf("%d of %d sent", n.ok, n.total) }

// errNoneSent ends a job whose service got none of its findings: the history
// says why of each.
var errNoneSent = errors.New("no finding was sent")

// stopping: ctx is a job's, and the server's stop cancelled it.
func stopping(ctx context.Context) bool { return errors.Is(context.Cause(ctx), errStopping) }

// sendStop is how long a stop waits for the finding being sent to a service. It
// begins with the stop, so beside the requests' own grace.
const sendStop = 30 * time.Second

// pastStop is ctx for one finding's send to a service: a stop of the server
// cancels it sendStop later only, so a page or an issue being made is not cut off
// and then recorded as not sent. Any other end of ctx ends it at once.
func (s *Server) pastStop(ctx context.Context) (context.Context, func()) {
	run, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	grace := s.sendGrace
	if grace <= 0 {
		grace = sendStop
	}
	unhook := context.AfterFunc(ctx, func() {
		if stopping(ctx) {
			select {
			case <-time.After(grace):
			case <-run.Done():
			}
		}
		cancel(context.Cause(ctx))
	})
	return run, func() { unhook(); cancel(nil) }
}

// jobRefusal is why a job did not start: a finding it was pressed with may
// no longer leave (its state changed while the job waited), or the
// engagement was archived meanwhile.
type jobRefusal string

func (r jobRefusal) Error() string { return string(r) }

// startJob adds a queued job of user under eng, named name, and returns its
// token. One account holds one job queued or running, the server at most
// exportJobsMax: errJobMine or errJobsFull says which refused it.
func (c *exportCache) startJob(user, eng, name string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	most := c.jobsMax
	if most <= 0 {
		most = exportJobsMax
	}
	n := 0
	for _, v := range c.items {
		if !v.pending() {
			continue
		}
		if v.user == user {
			return "", errJobMine
		}
		n++
	}
	if n >= most {
		return "", errJobsFull
	}
	return c.addLocked(cachedExport{user: user, eng: eng, job: true, state: jobQueued, name: name}), nil
}

// running marks job tok as running.
func (c *exportCache) running(tok string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if it, ok := c.items[tok]; ok {
		it.state = jobRunning
		c.items[tok] = it
	}
}

// finishJob ends job tok with its file or its send's counts, or with err, why it
// failed (a send of which nothing arrived has both); it is kept for exportKeep,
// a file within its account's cap.
func (c *exportCache) finishJob(tok string, f madeFile, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.items[tok]
	if !ok {
		return
	}
	it.exp = c.clock().Add(exportKeep)
	switch {
	case errors.Is(err, errNoneSent):
		it.state, it.madeFile = jobFailed, f
	case err != nil:
		it.state, it.reason = jobFailed, err.Error()
	default:
		it.state, it.madeFile = jobReady, f
	}
	c.items[tok] = it
	c.capLocked(it.user, tok)
}

// job is the job tok names, for the user who pressed it and under its
// engagement; anything else (another user, another engagement, an ended job
// that expired, unknown, a sent file) is not found, all alike.
func (c *exportCache) job(user, eng, tok string) (cachedExport, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.items[tok]
	if !ok || !it.job || it.user != user || it.eng != eng || (!it.pending() && c.clock().After(it.exp)) {
		return cachedExport{}, false
	}
	return it, true
}

// latest is user's newest job under eng, with its token.
func (c *exportCache) latest(user, eng string) (string, cachedExport, bool) {
	c.mu.Lock()
	newest := ""
	for k, v := range c.items {
		if v.job && v.user == user && v.eng == eng && (newest == "" || v.seq > c.items[newest].seq) {
			newest = k
		}
	}
	c.mu.Unlock()
	if newest == "" {
		return "", cachedExport{}, false
	}
	it, ok := c.job(user, eng, newest)
	return newest, it, ok
}

// jobView is the export page's job slot: the state ("" = no job), what it
// shows (the file's name, or why it failed), the address that polls it while
// it is queued or running, and once it ended its download, or the result of a
// send to a service.
type jobView struct {
	State, Text, URL, Download, Result string
}

func jobViewOf(eng, tok string, it cachedExport) jobView {
	v := jobView{State: it.state, Text: it.name}
	switch {
	case it.pending():
		v.URL = "/e/" + eng + "/export/job/" + tok
	case it.sent != nil:
		v.Text = it.sent.String()
		if it.row != 0 {
			v.Result = "/e/" + eng + "/export?sent=" + strconv.FormatInt(it.row, 10)
		}
	case it.state == jobReady:
		v.Text, v.Download = it.Filename, "/e/"+eng+"/export/download/"+tok
	case it.state == jobFailed:
		v.Text = it.reason
	}
	return v
}

// latestJob is the slot of user's newest job under eng (empty for none).
func (s *Server) latestJob(user, eng string) jobView {
	tok, it, ok := s.exports.latest(user, eng)
	if !ok {
		return jobView{}
	}
	return jobViewOf(eng, tok, it)
}

// exportJob is the job slot, which the page polls while the job runs: alone
// then, and once the job has ended with what it may have changed elsewhere on
// the page: the issued versions, the history and the states of the findings
// (not their ticks, which are the viewer's). A token that is not the viewer's
// under this engagement (another account's, expired, unknown), or of a deleted
// engagement, answers the empty slot alone, which polls no more.
func (s *Server) exportJob(w http.ResponseWriter, r *http.Request) {
	eng, tok, u := r.PathValue("eng"), r.PathValue("tok"), auth.UserFrom(r.Context())
	it, ok := s.exports.job(u.Username, eng, tok)
	ok = ok && !s.noEngagement(eng)
	var v jobView
	if ok {
		v = jobViewOf(eng, tok, it)
	}
	w.Header().Set("Cache-Control", "no-store")
	all := []drawn{{"export_job", v}}
	if ok && !it.pending() {
		if p, err := s.exportPage(r, nil); err != nil { // the slot ends its polls all the same
			s.log().Error("export: the page is not read again after a job", "eng", eng, "err", err)
		} else {
			v := &p.ExportV
			v.Issued.OOB, v.History.OOB = true, true
			all = append(all, drawn{"issued_panel", v.Issued}, drawn{"history_panel", v.History})
			for _, pr := range v.Picks {
				pr.OOB = true
				all = append(all, drawn{"pick_state", pr})
			}
		}
	}
	s.execAll(w, http.StatusOK, "export.html", all...)
}

// reserveJobFor is a queued job of user under eng, named name. The error says
// why there is none: errJobMine, errJobsFull or errStopping.
func (s *Server) reserveJobFor(user, eng, name string) (string, error) {
	if s.jobsCtx == nil || s.jobsCtx.Err() != nil {
		return "", errStopping
	}
	return s.exports.startJob(user, eng, name)
}

// reserveJob is reserveJobFor of the viewer under p's engagement, or "" once
// fail was told why there is none.
func (s *Server) reserveJob(p *page, name string, fail func(int, string)) string {
	tok, err := s.reserveJobFor(p.User.Username, p.Eng.ID, name)
	switch {
	case errors.Is(err, errJobMine):
		fail(http.StatusConflict, err.Error())
		return ""
	case err != nil:
		fail(http.StatusServiceUnavailable, err.Error())
		return ""
	}
	return tok
}

// ticksMax is how long the ticks in an address may be: a proxy in front of the
// server refuses a request line over 8 KB.
const ticksMax = 6000

// exportURL is the Export page of eng with t ticked, none the page as it opens.
// Too many for an address are kept with job tok, for as long as the job is.
func (s *Server) exportURL(eng, tok string, t ticks) string {
	q := t.form().Encode()
	if len(q) > ticksMax {
		s.exports.keepTicks(tok, t)
		q = "job=" + tok
	}
	if q != "" {
		q = "?" + q
	}
	return "/e/" + eng + "/export" + q
}

// keepTicks keeps t as what job tok was pressed with.
func (c *exportCache) keepTicks(tok string, t ticks) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if it, ok := c.items[tok]; ok {
		it.ticks = t
		c.items[tok] = it
	}
}

// queueJob reserves a job (reserveJob), runs it in the background (runJob) and
// sends the browser to the export page, whose slot shows it (a redirect: a
// reload presses nothing). What was ticked stays ticked.
func (s *Server) queueJob(w http.ResponseWriter, r *http.Request, p *page, work jobWork, fail func(int, string)) {
	tok := s.reserveJob(p, work.name, fail)
	if tok == "" {
		return
	}
	to := s.exportURL(p.Eng.ID, tok, ticksOf(r.PostForm))
	s.runJob(tok, p.User.Username, p.Eng.ID, work)
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// runJob makes job tok's file, a PDF once one of the exportJobsAtOnce workers
// is free, or its send to a service, of which one runs at a time. It leaves the
// queue with every worker it needs, also those it shares with the other
// exports, so what its build reads and checks is as it is then.
// The server's stop cancels it (StopWorkers) and Close waits for it, so nothing
// is written after the database closed and pandoc's folder is gone. Its line in
// the service log has a fixed word for how it ended: never why, which may quote
// the report. It starts the sweep worker too, which drops the job and its file
// once they expired.
func (s *Server) runJob(tok, user, eng string, work jobWork) {
	s.startSweep()
	s.jobsWG.Add(1)
	go func() {
		defer s.jobsWG.Done()
		ctx, began, dest := s.jobsCtx, time.Now(), work.dest
		workers := make(chan struct{}, 1) // its own
		switch {
		case work.pdf:
			workers = s.jobSlots
		case work.service:
			workers = s.sendSlot
		}
		var f madeFile
		err := error(errStopping)
		select {
		case workers <- struct{}{}:
			var run context.Context
			var release func()
			if run, release, err = s.holdWorkers(ctx, work.pdf); err == nil {
				s.exports.running(tok)
				f, err = s.buildSafe(run, eng, user, dest, work.build)
				release()
			}
			<-workers
		case <-ctx.Done():
		}
		if err != nil && stopping(ctx) {
			err = errStopping
		}
		s.exports.finishJob(tok, f, err)
		level := slog.LevelInfo
		if err != nil {
			level = slog.LevelWarn
		}
		s.log().Log(context.Background(), level, "export job ended", "eng", eng, "user", user, "destination", dest,
			"outcome", jobOutcome(err), "ms", time.Since(began).Milliseconds())
	}()
}

// holdWorkers waits for the workers of one export run (export.Runner.Hold). On a
// server without exports there is nothing to wait for: the build says so.
func (s *Server) holdWorkers(ctx context.Context, pdf bool) (run context.Context, release func(), err error) {
	if s.Export == nil {
		return ctx, func() {}, nil
	}
	return s.Export.Hold(ctx, pdf)
}

// errJobCrashed ends a job whose build panicked.
var errJobCrashed = errors.New("internal error")

// buildSafe runs build and turns a panic in it into errJobCrashed, logged
// with its stack: a job runs outside any request, where nothing else would
// catch it and the whole server would stop. The panic's value is free text:
// in err only, as a check run's crash.
func (s *Server) buildSafe(ctx context.Context, eng, user, dest string, build func(context.Context) (madeFile, error)) (f madeFile, err error) {
	defer func() {
		if p := recover(); p != nil {
			s.log().Error("export job crashed", "eng", eng, "user", user, "destination", dest, "err", fmt.Sprint(p), "stack", string(debug.Stack()))
			f, err = madeFile{}, errJobCrashed
		}
	}()
	return build(ctx)
}

// jobOutcome is the log's word for how a job ended.
func jobOutcome(err error) string {
	var refused jobRefusal
	switch {
	case err == nil:
		return "ready"
	case errors.Is(err, errStopping):
		return "stopped"
	case errors.As(err, &refused), errors.Is(err, store.ErrArchived), errors.Is(err, store.ErrInvalidValue),
		errors.Is(err, store.ErrIssueTaken), errors.Is(err, store.ErrIssueStale), errors.Is(err, store.ErrIssueReport):
		return "refused"
	case errors.Is(err, export.ErrTimedOut), errors.Is(err, errIssueBusy):
		return "timeout"
	}
	return "failed"
}

// dirsOf is the folders of refs.
func dirsOf(refs []store.FindingRef) []string {
	dirs := make([]string, len(refs))
	for i, ref := range refs {
		dirs[i] = ref.Dir
	}
	return dirs
}

// downloadJob makes the built-in file dl (any but full) of the findings in t.
// When it leaves the queue it reads u's account (jobUser) and them again: one
// that is no longer complete or reported refuses the job, so only finished
// findings leave, as they are then. So does one of the withdrawn that was
// restored.
func (s *Server) downloadJob(u config.User, engID, dl string, t ticks) func(context.Context) (madeFile, error) {
	return func(ctx context.Context) (madeFile, error) {
		u, err := s.jobUser(u, engID)
		if err != nil {
			return madeFile{}, err
		}
		eng, err := s.Store.Engagement(engID)
		if err != nil {
			return madeFile{}, err
		}
		refs, wd, msg := s.pickedReport(engID, t)
		if msg != "" {
			return madeFile{}, jobRefusal(msg)
		}
		began := time.Now()
		res, err := s.download(ctx, dl, eng, refs, wd, func() {})
		if err != nil && stopping(ctx) {
			return madeFile{}, errStopping
		}
		return madeFile{Result: res, row: s.record(u, engID, "download:"+dl, refs, len(wd), err, nil, began)}, err
	}
}

// retryClaim is a Retry's claim on the findings of a failed send: the send's
// history row, its findings as the press read them, and as claimed (the
// ones sent again marked retried).
type retryClaim struct {
	id           int64
	old, claimed string
}

// sendJob sends the findings in t to a destination, was as the press read it: a
// press's job has one whose file pandoc makes, one over MCP any. When it
// leaves the queue it reads them, the destination and u's account (jobUser)
// again and checks them as the press did: complete or reported, in the
// destination's statuses, u's to see and to send, and the engagement not
// archived. The withdrawn ones must still be. A destination that was deleted,
// that needs other workers now or that lists none of them refuses the job. A
// Retry's job then claims the failed send's findings (claim; nil for a press),
// and gives them back when the server's stop cuts its file off, so the failed
// send keeps its Retry.
func (s *Server) sendJob(u config.User, engID string, was export.Exporter, t ticks, claim *retryClaim) func(context.Context) (madeFile, error) {
	return func(ctx context.Context) (madeFile, error) {
		eng, err := s.Store.Engagement(engID)
		if err != nil {
			return madeFile{}, err
		}
		if eng.Archived {
			return madeFile{}, jobRefusal(store.ErrArchived.Error())
		}
		u, err := s.jobUser(u, engID)
		if err != nil {
			return madeFile{}, err
		}
		es, _ := s.exporters()
		ex, ok := findExporter(es, was.ID)
		if !ok {
			return madeFile{}, jobRefusal("unknown destination " + strconv.Quote(was.ID))
		}
		if ex.PDF() != was.PDF() || ex.Service() != was.Service() { // the job holds the workers of the other kind
			return madeFile{}, jobRefusal("the destination has changed: export again")
		}
		refs, wd, msg := s.pickedTicks(engID, t, ex.Statuses)
		if msg == "" {
			msg = noAppendix(ex, wd)
		}
		if msg == "" {
			msg = s.maySend(u, engID, refs)
		}
		if msg != "" {
			return madeFile{}, jobRefusal(msg)
		}
		if claim != nil {
			ok, err := s.Store.DB().SwapExportFindings(claim.id, claim.old, claim.claimed)
			if err != nil {
				return madeFile{}, err
			}
			if !ok { // another Retry of the send left the queue first
				return madeFile{}, jobRefusal("already retried")
			}
		}
		f, err := s.deliver(ctx, u, eng, ex, refs, wd, false)
		if errors.Is(err, errStopping) && claim != nil {
			if _, err := s.Store.DB().SwapExportFindings(claim.id, claim.claimed, claim.old); err != nil {
				s.log().Error("export: a Retry the stop cut off keeps its findings claimed", "eng", engID, "user", u.Username, "destination", ex.ID, "err", err)
			}
		}
		if err == nil && f.sent != nil && f.sent.ok == 0 {
			err = errNoneSent
		}
		return f, err
	}
}
