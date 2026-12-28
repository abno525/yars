package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// pruneEvery is how often the retention worker runs.
const pruneEvery = 24 * time.Hour

// startRetention starts the retention worker (once; it stops on Close, which
// waits for it): it runs daily now and then every day.
func (s *Server) startRetention() {
	d := s.Store.DB()
	if d == nil {
		return
	}
	s.pruneOnce.Do(func() {
		done := make(chan struct{})
		s.pruneDone = done
		go func() {
			defer close(done)
			t := time.NewTicker(pruneEvery)
			defer t.Stop()
			for {
				s.daily(d)
				select {
				case <-s.stop:
					return
				case <-t.C:
				}
			}
		}()
	})
}

// daily ends the deletions of engagements that are not finished, prunes,
// deletes the engagements archived longer than the archive days and tells the
// owners of tokens about to expire; a failure of one is logged and does not
// stop the others. Runs take turns.
func (s *Server) daily(d *db.DB) {
	s.dailyMu.Lock()
	defer s.dailyMu.Unlock()
	s.Store.FinishDeletes()
	stopping := func() bool {
		select {
		case <-s.stop: // the database closes with the server
			return true
		default:
			return false
		}
	}
	start := time.Now()
	p, err := s.prune(d)
	// each deletion has an audit line and a log line of its own
	engs := s.Store.DeleteDue(time.Now(), stopping)
	gone := []any{"audit", p.Audit, "check_runs", p.CheckRuns, "sessions", p.Sessions,
		"ai_calls", p.AIUsage, "rule_results", p.RuleResults, "webhook_deliveries", p.Deliveries, "notifications", p.Notifications,
		"engagements", engs, "ms", time.Since(start).Milliseconds()}
	switch {
	case err == nil:
		s.log().Info("retention: the daily prune finished", gone...)
	case !stopping():
		s.log().Error("retention: the daily prune failed", append(gone, "err", err)...)
	}
	if s.Notifier != nil && !stopping() {
		start = time.Now()
		switch err := s.Notifier.Tokens(time.Now()); {
		case err == nil:
			s.log().Info("token notices: the daily run finished", "ms", time.Since(start).Milliseconds())
		case !stopping():
			s.log().Error("token notices: the daily run failed", "err", err)
		}
	}
}

// prune deletes what the retention settings no longer keep; a run that
// deleted anything is audited by yars, also one that failed after it.
func (s *Server) prune(d *db.DB) (db.Pruned, error) {
	r, err := d.Retention()
	if err != nil {
		return db.Pruned{}, err
	}
	p, err := d.Prune(time.Now(), r)
	if p.Audit+p.CheckRuns+p.Sessions+p.AIUsage+p.RuleResults+p.Deliveries+p.Notifications > 0 {
		detail := fmt.Sprintf("audit %d · check runs %d · sessions %d", p.Audit, p.CheckRuns, p.Sessions)
		if p.AIUsage > 0 {
			detail += fmt.Sprintf(" · AI calls %d", p.AIUsage)
		}
		if p.RuleResults > 0 {
			detail += fmt.Sprintf(" · rule results %d", p.RuleResults)
		}
		if p.Deliveries > 0 {
			detail += fmt.Sprintf(" · deliveries %d", p.Deliveries)
		}
		if p.Notifications > 0 {
			detail += fmt.Sprintf(" · notifications %d", p.Notifications)
		}
		if err != nil {
			detail += " · not finished"
		}
		err = errors.Join(err, d.Audit("yars", "retention.prune", "", detail))
	}
	return p, err
}

// retentionFields are the Retention panel's inputs and their labels, in
// the order of db.Retention.
var retentionFields = [][2]string{{"audit_days", "Audit log"}, {"check_run_days", "Check runs"}, {"session_days", "Sessions"}, {"archive_days", "Archived engagements"}}

// retentionSave stores the Retention panel (POST /admin/system/retention):
// each value 0–3650 days (the archive days not 1–29), or the page answers 400
// naming the field and stores nothing. Numbers that somebody saved meanwhile
// are not written over: 409, with what was typed on top of them.
func (s *Server) retentionSave(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	base := r.PostForm.Get("base")
	var n [4]int
	var bad error
	badField, typed := "", map[string]string{}
	for i, f := range retentionFields {
		typed[f[0]] = r.PostForm.Get(f[0])
		v, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get(f[0])))
		archive := f[0] == "archive_days"
		if (err != nil || v < 0 || v > 3650 || archive && v > 0 && v < db.ArchiveMinDays) && bad == nil {
			says := "0 to 3650 days"
			if archive {
				says = fmt.Sprintf("0, or %d to 3650 days", db.ArchiveMinDays)
			}
			bad, badField = fmt.Errorf("%s: %s", f[1], says), f[0]
		}
		n[i] = v
	}
	if bad != nil {
		s.systemPageStatus(w, r, http.StatusBadRequest, systemAdmin{Retention: typed, RetentionBase: base, RetentionError: bad.Error(), RetentionBad: badField})
		return
	}
	ret := db.Retention{AuditDays: n[0], CheckRunDays: n[1], SessionDays: n[2], ArchiveDays: n[3]}
	err := s.Store.SetRetention(ret, base, auth.UserFrom(r.Context()))
	switch {
	case err == nil:
		http.Redirect(w, r, "/admin/system#retention", http.StatusSeeOther)
	case errors.Is(err, store.ErrConflict):
		now, err := s.Store.DB().Retention()
		if err != nil {
			s.fail(w, err)
			return
		}
		// the next save writes; the first field takes the focus, so the browser
		// shows the panel
		s.systemPageStatus(w, r, http.StatusConflict, systemAdmin{Retention: typed, RetentionBase: now.Base(),
			RetentionError: "The retention changed since you read it", RetentionBad: retentionFields[0][0]})
	default:
		s.fail(w, err)
	}
}

// retentionView fills the Retention panel: the settings and their base (unless
// v has what a refused save sent), how many engagements the archive days
// delete within a week (the length of the grace, so an admin sees after a Save
// what the number takes) and the last prune.
func (s *Server) retentionView(v *systemAdmin) error {
	d := s.Store.DB()
	if v.Retention == nil {
		r, err := d.Retention()
		if err != nil {
			return err
		}
		v.Retention, v.RetentionBase = map[string]string{}, r.Base()
		for i, n := range []int{r.AuditDays, r.CheckRunDays, r.SessionDays, r.ArchiveDays} {
			v.Retention[retentionFields[i][0]] = strconv.Itoa(n)
		}
	}
	dates, err := s.Store.DeleteDates()
	if err != nil {
		return err
	}
	// in UTC, as DeleteOn: a local week can be an hour shorter than the grace
	week := time.Now().UTC().AddDate(0, 0, db.ArchiveGraceDays)
	for _, on := range dates {
		if !on.After(week) {
			v.DueSoon++
		}
	}
	v.LastPrune = "—"
	if l, _, err := d.AuditQuery(db.AuditFilter{Action: "retention.prune", Limit: 1}); err == nil && len(l) == 1 {
		// the time is an element, so the detail is its own field beside it
		v.LastPrune, v.LastPruneDetail = when(l[0].TS), l[0].Detail
	}
	return nil
}
