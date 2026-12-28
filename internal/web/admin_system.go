package web

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/backup"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

// systemAdmin is Admin › System: the health checks, the backup download,
// the CLI operations as buttons with the last one's result, and the
// server's counts and sizes.
type systemAdmin struct {
	Users, Engagements, Archived, Findings, Messages int
	DBSize, IndexBuild, DataDir, Uptime              string
	Started                                          template.HTML // when the server started (timeEl)
	Version                                          string        // the running build's ("—" when unknown)
	Schema                                           int
	Op, OpResult                                     string        // the operation run and what came of it
	OpOK                                             bool          // … it worked
	OpItems                                          []string      // Migrate status: what still needs migrating
	LastBackup                                       template.HTML // the last backup download's time ("—" when none)
	BackupBy, BackupKey, BackupSize, BackupSealed    string        // … who, with the key or not, its size, encrypted or not
	BackupError                                      string        // why a download was not made
	GitClone                                         string        // the clone path of an engagement ("—" without the git server)
	Health                                           healthAdmin
	// BackupKeys is the Backup encryption panel (backupkeys.go)
	BackupKeys backupKeysView
	// Retention: the settings, the last prune (its time, "—" when
	// none, and what it removed), and a refused save's numbers as typed and
	// its reason
	Retention                       map[string]string // by the field's name
	RetentionBase                   string            // db.Retention.Base of the numbers the page was read with
	DueSoon                         int               // the archived engagements it deletes within 7 days
	LastPrune                       template.HTML
	LastPruneDetail, RetentionError string
	RetentionBad                    string      // the refused field, which takes the focus
	AIUsage                         aiUsageView // the AI usage panel
	// Restore: a refused upload's reason, a restore just made (shown
	// once) and the last one ("—" when none)
	RestoreError          string
	RestoreBad            string // the refused field, which takes the focus
	Restored              *restoreResult
	LastRestore           template.HTML
	RestoreBy, RestoreDir string
	// State is what the server does now and the last lines of its log
	State stateView
}

// healthAdmin is the System page's Health panel: one row per check.
type healthAdmin struct {
	Rows             []healthRow
	Checked          template.HTML // when the checks ran: the clock today, else the day
	Errors, Warnings int
	at               time.Time // when the checks ran
}

// healthRow is one check: its state ("good", "warn", "bad", "off") and
// tag label, the result in a few words and the detail behind it.
type healthRow struct {
	Name, URL, State, Label, Result, Detail string
	detailFor                               detailFor
	eng                                     string
}

// healthResult is what a check found.
type healthResult struct {
	State, Label, Result, Detail string
	detailFor                    detailFor
	// eng is the engagement a check stopped at: only who sees it reads Result
	// and Detail ("" = none)
	eng string
}

// detailFor is a check's detail for an admin who sees the engagements of
// sees; nil when it names no finding. A run is kept and shown to every admin.
type detailFor func(sees func(eng string) bool) string

// seenBy is v for an admin who sees the engagements of sees.
func (v healthAdmin) seenBy(sees func(eng string) bool) healthAdmin {
	v.Rows = slices.Clone(v.Rows) // the kept run's
	for i, h := range v.Rows {
		if h.detailFor != nil {
			v.Rows[i].Detail = cmp.Or(h.detailFor(sees), "—")
		}
		if h.eng != "" && !sees(h.eng) {
			v.Rows[i].Result, v.Rows[i].Detail = "another engagement", "—"
		}
	}
	return v
}

func (s *Server) routesAdminSystem(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/system", s.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		s.systemPage(w, r, systemAdmin{})
	}))
	// a POST, so the cross-origin check covers it: a link elsewhere can't
	// make an admin's browser save a backup (with the key)
	mux.HandleFunc("POST /admin/system/backup", s.adminOnly(s.backup))
	mux.HandleFunc("POST /admin/system/backup/keys", s.adminOnly(s.backupKeysSave))
	mux.HandleFunc("POST /admin/system/check", s.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		// Run integrity: fsck reads every object of every repository, which
		// can outlast the server's write deadline (lifted for admins only)
		clearDeadlines(w)
		// its AI ping is a call made by this admin (AI usage)
		s.runHealth(rules.WithCaller(r.Context(), rules.Caller{User: auth.UserFrom(r.Context()).Username}), true)
		http.Redirect(w, r, "/admin/system", http.StatusSeeOther)
	}))
	mux.HandleFunc("POST /admin/system/retention", s.adminOnly(s.retentionSave))
	mux.HandleFunc("POST /admin/system/restore", s.adminOnly(s.restoreUpload))
	mux.HandleFunc("POST /admin/system/sync", s.adminOnly(s.systemOp("sync")))
	mux.HandleFunc("POST /admin/system/reindex", s.adminOnly(s.systemOp("reindex")))
	mux.HandleFunc("POST /admin/system/migrate", s.adminOnly(s.systemOp("migrate")))
	// the log at debug for 15 minutes: a POST only, so the cross-origin check
	// covers it
	mux.HandleFunc("POST /admin/system/debug", s.adminOnly(s.debugSwitch))
	// Health is part of the System page
	mux.HandleFunc("GET /admin/health", s.adminOnly(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/system", http.StatusSeeOther)
	}))
}

// dur shows a duration for people: ms or s when short, hours and minutes
// when long.
func dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return strconv.FormatInt(max(d.Milliseconds(), 1), 10) + " ms"
	case d < time.Minute:
		return strconv.FormatFloat(d.Seconds(), 'f', 1, 64) + " s"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " min"
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h %02d min", int(d/time.Hour), int(d%time.Hour/time.Minute))
	default:
		return fmt.Sprintf("%d d %d h", int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour))
	}
}

// size shows a byte count: B, KB, MB, GB.
func size(n int64) string {
	switch {
	case n < 1024:
		return strconv.FormatInt(n, 10) + " B"
	case n < 1<<20:
		return strconv.FormatFloat(float64(n)/1024, 'f', 1, 64) + " KB"
	case n < 1<<30:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MB"
	default:
		return strconv.FormatFloat(float64(n)/(1<<30), 'f', 1, 64) + " GB"
	}
}

func (s *Server) systemPage(w http.ResponseWriter, r *http.Request, v systemAdmin) {
	s.systemPageStatus(w, r, http.StatusOK, v)
}

// systemPageStatus renders the System page with status (400 for a refused
// form, whose reason v carries).
func (s *Server) systemPageStatus(w http.ResponseWriter, r *http.Request, status int, v systemAdmin) {
	s.adminPage(w, r, "system", status, func(p *page) error {
		d := s.Store.DB()
		var err error
		if v.Users, err = d.UserCount(); err != nil {
			return err
		}
		engs, err := s.Index.Engagements()
		if err != nil {
			return err
		}
		v.Engagements = len(engs)
		for _, e := range engs {
			if e.Archived {
				v.Archived++
			}
		}
		v.Findings = s.Index.Findings()
		if v.Messages, err = d.ChatCount(); err != nil {
			return err
		}
		n, err := d.Size()
		if err != nil {
			return err
		}
		v.DBSize = size(n)
		v.IndexBuild = "—"
		if b := s.Index.LastBuild(); b > 0 {
			v.IndexBuild = dur(b)
		}
		v.Schema, _ = d.Version()
		v.DataDir = s.Store.Repo().Dir
		v.Started = timeEl(s.started, shapeFull)
		v.Uptime = dur(time.Since(s.started))
		v.Version = cmp.Or(s.Version, "—")
		v.LastBackup, v.BackupBy, v.BackupKey, v.BackupSize, v.BackupSealed = "—", "—", "—", "—", "—"
		if l, _, err := d.AuditQuery(db.AuditFilter{Action: "backup", Limit: 1}); err == nil && len(l) == 1 {
			v.LastBackup, v.BackupBy = when(l[0].TS), l[0].Actor
			v.BackupKey, v.BackupSize, v.BackupSealed = backupDetail(l[0].Detail)
		}
		if err := s.backupKeysView(&v.BackupKeys); err != nil {
			return err
		}
		v.GitClone = "—"
		if s.Git != nil {
			v.GitClone = "/git/e/<id>"
		}
		sees, err := s.Store.SeenBy(p.User)
		if err != nil {
			return err
		}
		v.Health = s.lastHealthOr(r.Context()).seenBy(sees)
		if err := s.retentionView(&v); err != nil {
			return err
		}
		if v.AIUsage, err = s.aiUsageFor(d); err != nil {
			return err
		}
		s.restoreView(r, &v)
		v.State = stateViewOf(s.Status())
		if js := s.flash.take(r, "sysop"); js != "" {
			var op sysOp
			if json.Unmarshal([]byte(js), &op) == nil {
				v.Op, v.OpResult, v.OpOK, v.OpItems = op.Op, op.Result, op.OK, op.Items
			}
		}
		p.Admin.System = v
		return nil
	})
}

// sysOp is an operation's result, carried to the page after the redirect.
type sysOp struct {
	Op, Result string
	OK         bool
	Items      []string
}

// systemOp runs one of the CLI operations, then redirects to the System
// page, which shows its result once (a reload doesn't run it again).
func (s *Server) systemOp(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := s.runOp(op)
		s.audit(auth.UserFrom(r.Context()).Username, "system."+op, "", v.Result)
		if js, err := json.Marshal(v); err == nil {
			s.flash.put(r, "sysop", string(js))
		}
		http.Redirect(w, r, "/admin/system", http.StatusSeeOther)
	}
}

// runOp runs one operation of the System page.
func (s *Server) runOp(op string) sysOp {
	v := sysOp{Op: op}
	switch op {
	case "sync":
		if err := s.Store.SyncPointers(); err != nil {
			v.Result = err.Error()
		} else {
			v.OK, v.Result = true, "Synced"
		}
	case "reindex":
		if d, err := s.Index.Rebuild(); err != nil {
			v.Result = err.Error()
		} else {
			v.OK, v.Result = true, "Rebuilt · "+dur(d)
		}
	case "migrate":
		if s.MigrateStatus != nil {
			v.Items = s.MigrateStatus()
		}
		ver, _ := s.Store.DB().Version()
		v.OK = len(v.Items) == 0
		v.Result = "Schema v" + strconv.Itoa(ver) + " · " + plural(len(v.Items), "item") + " to migrate"
	}
	return v
}

// backupDetail reads the detail of a backup's audit row, "with key · 48.0 MB
// · encrypted", for the Backup panel. Rows of older versions have no third
// part, the oldest no size either: those are "—".
func backupDetail(s string) (key, size, enc string) {
	key, rest, _ := strings.Cut(s, " · ")
	size, how, _ := strings.Cut(rest, " · ")
	switch how {
	case "encrypted":
		enc = "Yes"
	case "plain":
		enc = "No"
	}
	return cmp.Or(key, "—"), cmp.Or(size, "—"), cmp.Or(enc, "—")
}

// defaultBackupIdle is how long the client of a backup download may take
// nothing before the download is cut.
const defaultBackupIdle = 2 * time.Minute

// buildBackup writes a ZIP of the data directory (backup.Write) to a
// temporary file of the server's own (0600, in TMPDIR: never in the data
// folder, which the backup walks) and returns it rewound, with its size and
// whether it is encrypted: to the backup keys, when there are any. Keys that
// do not read are an error, never a plain file. The main repo and every
// engagement repo are copied under the store's lock of it, so the locks are
// held for writes to the local disk only, never for a client. One ZIP is
// built at a time: a second download waits. The caller closes and removes
// the file.
func (s *Server) buildBackup(r *http.Request, withKey bool) (*os.File, int64, bool, error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	// the client left while this download waited for another's build
	if err := r.Context().Err(); err != nil {
		return nil, 0, false, err
	}
	to, err := backup.Recipients(s.Store.DB())
	if err != nil {
		return nil, 0, false, err
	}
	f, err := os.CreateTemp("", "yars-backup-*.zip")
	if err != nil {
		return nil, 0, false, err
	}
	n, err := backup.Write(f, s.Store.Repo().Dir, s.Store.DB(), s.Store, backup.Options{WithKey: withKey, Recipients: to})
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, 0, false, err
	}
	return f, n, len(to) > 0, nil
}

// backup answers the Download backup form with a ZIP of the data directory:
// the main repo, every engagement repo, the evidence and a snapshot of the
// database at .yars/yars.db; the secret key only with key=1. With backup keys
// the ZIP is encrypted to them. It is built whole first (buildBackup), so a
// build that fails is an error page, never a broken download, and the client
// gets the size before the first byte. One that a restore would refuse for a
// name in it is not made, and the panel says why. It is sent without any lock,
// under a write deadline that moves ahead with each piece: a slow line is
// never cut, a client that takes nothing for the idle time is.
func (s *Server) backup(w http.ResponseWriter, r *http.Request) {
	withKey := r.PostFormValue("key") == "1"
	by := auth.UserFrom(r.Context()).Username
	start := time.Now()
	idle := s.backupIdle
	if idle <= 0 {
		idle = defaultBackupIdle
	}
	rc := http.NewResponseController(w)
	f, n, encrypted, err := s.buildBackup(r, withKey)
	// the request's own write deadline may have passed while the ZIP was built
	rc.SetWriteDeadline(time.Now().Add(idle)) // an error: not a net/http connection (tests)
	if errors.Is(err, backup.ErrNotRestorable) {
		// why is on the page: a path can hold the title of a finding
		s.log().Error("backup: not made, a restore would refuse it", "user", by, "ms", time.Since(start).Milliseconds())
		s.systemPageStatus(w, r, http.StatusInternalServerError, systemAdmin{BackupError: err.Error()})
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	if s.backupBuilt != nil {
		s.backupBuilt(f.Name())
	}
	name, kind, how := "yars-backup-"+time.Now().Format("2006-01-02-1504")+".zip", "application/zip", "plain"
	if encrypted {
		name, kind, how = name+".age", "application/octet-stream", "encrypted"
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	if err := sendBuilt(w, f, idle); err != nil {
		// headers are gone: the download ends broken rather than silently short
		s.log().Error("backup: the download ended part way", "user", by, "err", err)
		panic(http.ErrAbortHandler)
	}
	detail := "without key"
	if withKey {
		detail = "with key"
	}
	s.audit(by, "backup", "", detail+" · "+size(n)+" · "+how)
	s.log().Info("backup downloaded", "user", by, "bytes", n, "with_key", withKey, "encrypted", encrypted, "ms", time.Since(start).Milliseconds())
}

// sendBuilt sends f, a download built whole, under an idle deadline: it goes in
// small pieces, each with the whole idle time, so a slow line is never cut, and
// a client that takes nothing for that long is.
func sendBuilt(w http.ResponseWriter, f *os.File, idle time.Duration) error {
	out := idleWriter{w, http.NewResponseController(w), idle}
	_, err := io.Copy(out, f)
	out.rc.SetWriteDeadline(time.Now().Add(idle)) // the last of it is flushed after the handler
	return err
}

// lastHealthOr is the last run of the health checks, which the System page
// shows without running them again; before any run it runs them, without
// the AI ping.
func (s *Server) lastHealthOr(ctx context.Context) healthAdmin {
	if h := s.lastHealth.Load(); h != nil {
		v := *h
		v.Checked = timeElNow(v.at, shapeToday, time.Now())
		return v
	}
	return s.runHealth(ctx, false)
}

// runHealth runs the checks and keeps the result; full is Run integrity:
// it also asks the AI provider for a reply (a paid call), runs SQLite's
// full integrity check and fsck on every repository (slow, so only then).
func (s *Server) runHealth(ctx context.Context, full bool) healthAdmin {
	v := s.health(ctx, full)
	s.lastHealth.Store(&v)
	return v
}

// health runs every check of the System page's Health panel (full: Run
// integrity, see runHealth).
func (s *Server) health(ctx context.Context, full bool) healthAdmin {
	s.healthRuns.Add(1)
	now := time.Now()
	v := healthAdmin{at: now, Checked: timeElNow(now, shapeToday, now)}
	check := func(name, url string, fn func() healthResult) {
		h := fn()
		if h.Detail == "" {
			h.Detail = "—"
		}
		v.Rows = append(v.Rows, healthRow{Name: name, URL: url, State: h.State, Label: h.Label, Result: h.Result, Detail: h.Detail, detailFor: h.detailFor, eng: h.eng})
		switch h.State {
		case "bad":
			v.Errors++
		case "warn":
			v.Warnings++
		}
	}
	check("Rules", "/admin/rules", s.healthRules)
	check("Destinations", "", s.healthDests)
	check("pandoc + PDF engine", "", s.healthPandoc)
	check("Git server repos", "", s.healthGit)
	check("AI provider", "/admin/ai", func() healthResult { return s.healthAI(ctx, full) })
	check("Disk free", "", s.healthDisk)
	check("Database integrity", "", func() healthResult { return s.healthDB(full) })
	check("Git repositories", "", func() healthResult { return s.healthFsck(full) })
	check("Database and files", "", func() healthResult { return s.healthCompare(full) })
	return v
}

// healthCompare holds the database against the finding files
// (store.Compare; Run integrity only: it reads every finding).
func (s *Server) healthCompare(full bool) healthResult {
	if !full {
		// until Run integrity: what the start's pass found, when it ran
		if res, ok := s.Store.AtStart(); ok {
			return atStart(compareResult(res))
		}
		return healthResult{State: "off", Label: "Not run", Result: "Not run"}
	}
	res, err := s.Store.Compare()
	if err != nil {
		h := hBad("check failed", err.Error())
		var at *store.PlaceError
		if errors.As(err, &at) {
			h.eng = at.Eng
		}
		return h
	}
	return compareResult(res)
}

// compareResult is a compare as the Health row shows it: counts in the
// result, the IDs behind them in the detail. Rows of a finding no folder
// holds and approvals for other text are states YARS keeps on purpose: they
// are counted, and the row stays OK. A finding ID in two folders and a
// finding file that does not parse are errors; the start's journal rows are
// named beside them, so an error hides no write the start made or left.
func compareResult(res store.Integrity) healthResult {
	// the start's pass only: writes it made from the journal, and journal
	// rows it could not use (a warning: someone should look at the finding)
	var journal []string
	if n := len(res.Replayed); n > 0 {
		journal = append(journal, plural(n, "write")+" replayed")
	}
	if n := len(res.Unreplayed); n > 0 {
		journal = append(journal, plural(n, "journal row")+" not replayed")
	}
	if res.Faults() > 0 {
		var parts []string
		if n := len(res.Unreadable); n > 0 {
			parts = append(parts, plural(n, "unreadable finding"))
		}
		if n := len(res.Duplicate); n > 0 {
			parts = append(parts, plural(n, "duplicate ID"))
		}
		return namesIDs(hBad(strings.Join(append(parts, journal...), " · "), ""), slices.Concat(res.Unreadable, res.Duplicate, res.Replayed, res.Unreplayed))
	}
	parts := append([]string{plural(res.Findings, "finding")}, journal...)
	if n := len(res.NoFinding); n > 0 {
		parts = append(parts, plural(n, "row")+" without a finding")
	}
	if n := len(res.Drifted); n > 0 {
		parts = append(parts, plural(n, "approval")+" for other text")
	}
	result, ids := strings.Join(parts, " · "), slices.Concat(res.Replayed, res.Unreplayed, res.NoFinding, res.Drifted)
	if len(res.Unreplayed) > 0 {
		return namesIDs(hWarn(result, ""), ids)
	}
	return namesIDs(hGood(result, ""), ids)
}

// namesIDs is h with ids ("acme/F-001") as its detail: all of them counted
// until an admin is known (seenBy).
func namesIDs(h healthResult, ids []string) healthResult {
	h.detailFor = func(sees func(eng string) bool) string {
		seen, others := store.SplitSeen(ids, sees)
		return store.AndOthers(someIDs(seen), len(others))
	}
	h.Detail = h.detailFor(func(string) bool { return false })
	return h
}

// atStart marks a result as the start's: its detail begins with "start".
func atStart(h healthResult) healthResult {
	start := func(detail string) string {
		if detail == "" {
			return "start"
		}
		return "start · " + detail
	}
	h.Detail = start(h.Detail)
	if of := h.detailFor; of != nil {
		h.detailFor = func(sees func(eng string) bool) string { return start(of(sees)) }
	}
	return h
}

// someIDs names the first five of ids, then how many more there are.
func someIDs(ids []string) string {
	const shown = 5
	if len(ids) <= shown {
		return strings.Join(ids, ", ")
	}
	return strings.Join(ids[:shown], ", ") + " and " + strconv.Itoa(len(ids)-shown) + " more"
}

// healthFsck runs git fsck on the main repository and every engagement's
// (Run integrity only: it reads every object): the first one that fails is
// named, with git's message.
func (s *Server) healthFsck(full bool) healthResult {
	if !full {
		return healthResult{State: "off", Label: "Not run", Result: "Not run"}
	}
	if err := s.Store.Repo().Fsck(); err != nil {
		return hBad("main", err.Error())
	}
	ids, err := s.Store.EngagementIDs()
	if err != nil {
		return hBad("unreadable", err.Error())
	}
	sort.Strings(ids)
	for _, id := range ids {
		r, err := s.Store.EngRepo(id)
		if err == nil {
			err = r.Fsck()
		}
		if err != nil {
			h := hBad(id, err.Error())
			h.eng = id
			return h
		}
	}
	return hGood(plural(len(ids)+1, "repo"), "fsck")
}

func hBad(result, detail string) healthResult {
	return healthResult{State: "bad", Label: "Error", Result: result, Detail: detail}
}

func hGood(result, detail string) healthResult {
	return healthResult{State: "good", Label: "OK", Result: result, Detail: detail}
}

func (s *Server) healthGit() healthResult {
	out, err := exec.Command("git", "--version").Output()
	if err != nil {
		return hBad("git missing", err.Error())
	}
	ver := strings.TrimSpace(string(out))
	ids, err := s.Store.EngagementIDs()
	if err != nil {
		return hBad("unreadable", err.Error())
	}
	broken := 0
	for _, id := range ids {
		if _, err := s.Store.EngHead(id); err != nil {
			broken++
		}
	}
	res := plural(len(ids)+1, "repo")
	if broken > 0 {
		return hBad(res+" · "+strconv.Itoa(broken)+" unreadable", ver)
	}
	return hGood(res, ver)
}

// healthDB checks the database: quick_check on a page load, the full
// integrity_check on Run integrity.
func (s *Server) healthDB(full bool) healthResult {
	d := s.Store.DB()
	check, name := d.Check, "quick_check"
	if full {
		check, name = d.Integrity, "integrity_check"
	}
	res, err := check()
	if err != nil {
		return hBad("check failed", err.Error())
	}
	n, _ := d.Size()
	ver, _ := d.Version()
	detail := name + " " + res + " · schema v" + strconv.Itoa(ver)
	if res != "ok" || ver != db.SchemaVersion {
		return hBad(size(n), detail)
	}
	return hGood(size(n), detail)
}

func (s *Server) healthDisk() healthResult {
	dir := s.Store.Repo().Dir
	free, total, err := diskSpace(dir)
	if err != nil {
		return hBad("unknown", err.Error())
	}
	res := size(free) + " of " + size(total)
	switch {
	case free < 1<<30:
		return hBad(res, dir)
	case total > 0 && free*10 < total:
		return healthResult{State: "warn", Label: "Warning", Result: res, Detail: dir}
	}
	return hGood(res, dir)
}

func (s *Server) healthAI(ctx context.Context, ping bool) healthResult {
	off := healthResult{State: "off", Label: "Off", Result: "Off"}
	rn := s.runner()
	if rn == nil {
		return off
	}
	c, key, fromEnv := rn.Effective()
	if c.Provider == "" {
		return off
	}
	res := c.Provider + " · " + c.Model
	if key == "" {
		return hBad(res, "no key")
	}
	src := "stored key"
	if fromEnv {
		src = c.APIKeyEnv
	}
	if !ping {
		return healthResult{State: "off", Label: "Not run", Result: res, Detail: src}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	took, err := rn.Ping(ctx)
	if err != nil {
		return healthResult{State: "warn", Label: "Warning", Result: res, Detail: err.Error()}
	}
	return hGood(res, src+" · reply in "+dur(took))
}

func (s *Server) healthRules() healthResult {
	if s.Rules == nil {
		return hOff
	}
	set := s.Rules.Rules()
	res := strconv.Itoa(len(set.Rules)) + " loaded"
	if n := len(set.Problems); n > 0 {
		return hBad(res+" · "+strconv.Itoa(n)+" invalid", fmt.Sprint(set.Problems[0]))
	}
	return hGood(res, "")
}

var hOff = healthResult{State: "off", Label: "Off", Result: "Off"}

func hWarn(result, detail string) healthResult {
	return healthResult{State: "warn", Label: "Warning", Result: result, Detail: detail}
}

// healthDests lists the export destinations (.yars/exporters); one that
// doesn't load is an error.
func (s *Server) healthDests() healthResult {
	if s.Export == nil {
		return hOff
	}
	es, errs := s.exporters()
	var names []string
	for _, e := range es {
		names = append(names, e.Name)
	}
	res := strings.Join(names, ", ")
	if res == "" {
		res = "None"
	}
	if len(errs) > 0 {
		return hBad(res+" · "+strconv.Itoa(len(errs))+" invalid", errs[0])
	}
	if len(es) == 0 {
		return healthResult{State: "off", Label: "Off", Result: res, Detail: ".yars/exporters"}
	}
	return hGood(res, plural(len(es), "destination"))
}

// firstLine is the first line of a command's output.
func firstLine(b []byte) string {
	l, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(l)
}

// healthPandoc checks pandoc (Word and PDF downloads) and xelatex, its PDF
// engine.
func (s *Server) healthPandoc() healthResult {
	if s.Export == nil {
		return hOff
	}
	if s.Export.PandocPath == "" {
		return hWarn("pandoc missing", "PDF and Word downloads off")
	}
	out, err := exec.Command(s.Export.PandocPath, "--version").Output()
	if err != nil {
		return hBad("pandoc fails", err.Error())
	}
	ver := firstLine(out)
	xe, err := exec.LookPath("xelatex")
	if err != nil {
		return hWarn(ver+" · no xelatex", "PDF downloads fail")
	}
	xo, err := exec.Command(xe, "--version").Output()
	if err != nil {
		return hWarn(ver+" · xelatex fails", err.Error())
	}
	return hGood(ver+" · xelatex", firstLine(xo))
}
