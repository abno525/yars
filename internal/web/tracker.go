package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/events"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

const (
	// trackerEvery is how often the statuses of the sent issues are read, and
	// trackerDaily how often the one of an issue that is done or not there,
	// and those of an archived engagement.
	trackerEvery = 15 * time.Minute
	trackerDaily = 24 * time.Hour
	// trackerMost is the most requests of one pass.
	trackerMost = 500
	// trackerHost is how long one Jira is asked in a pass: a slow one leaves the
	// others their time.
	trackerHost = 5 * time.Minute
	// trackerForbidden is how many answers 403 in a row end the pass of a
	// destination: one is about its issue, so many are about the key.
	trackerForbidden = 20
	// trackerSlack: a pass can start a little early, counted from the one
	// before, and must not wait for the next one for it.
	trackerSlack = time.Minute
)

// tracker is the state of the worker.
type tracker struct {
	once  sync.Once
	done  chan struct{}        // closes when the worker has ended (nil: never started)
	mu    sync.Mutex           // one pass at a time
	pause map[string]time.Time // until when a Jira asked for no requests, by its KeyName

	// tests; 0 = trackerEvery, trackerMost, trackerHost, trackerForbidden
	every     time.Duration
	most      int
	host      time.Duration
	forbidden int
}

// startTracker starts the worker that reads the status of the sent Jira issues
// (once; it stops on Close, which waits for it): a pass every trackerEvery,
// none at the start.
func (s *Server) startTracker() {
	if s.Export == nil || s.Store.DB() == nil {
		return
	}
	s.track.once.Do(func() {
		done := make(chan struct{})
		s.track.done = done
		ctx, cancel := context.WithCancel(context.Background())
		go func() { // a stop also ends a read that waits for its answer
			select {
			case <-s.stop:
				cancel()
			case <-done:
			}
		}()
		go func() {
			defer close(done)
			defer cancel()
			t := time.NewTicker(cmp.Or(s.track.every, trackerEvery))
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					s.trackPass(ctx, time.Now())
				}
			}
		}()
	})
}

// trackPass reads the statuses that are due, with the server's key of each
// destination, one after the other. It gives how many were read and how many of
// those are new. A status changes nothing of the finding: it is kept beside the
// issue's key and shown. No account acts, so there is no audit line. Passes take
// turns.
//
// A destination whose key is refused, one that forbids trackerForbidden issues in
// a row, and a Jira that does not answer, asks for a pause or has taken
// trackerHost, is asked no more in this pass; after a pause it asked for (429 or
// 503 with Retry-After) not before that is over. One warn line for each
// destination, code and pass says what went wrong, never with Jira's words.
func (s *Server) trackPass(ctx context.Context, now time.Time) (read, changed int) {
	d := s.Store.DB()
	if s.Export == nil || d == nil {
		return 0, 0
	}
	s.track.mu.Lock()
	defer s.track.mu.Unlock()
	began := time.Now()
	rows, err := d.AllExportRemotes()
	if err != nil {
		if ctx.Err() == nil {
			s.log().Error("tracker: the sent issues are not listed", "err", err)
		}
		return 0, 0
	}
	if len(rows) == 0 {
		return 0, 0
	}
	defer func() {
		if read > 0 && ctx.Err() == nil {
			s.log().Info("tracker: the statuses were read", "read", read, "changed", changed, "ms", time.Since(began).Milliseconds())
		}
	}()
	// the time of the pass and not of each read: the next pass counts from it
	at := now.UTC().Format(time.RFC3339)
	es, _ := s.exporters()
	stopped := map[string]bool{} // an Endpoint or a KeyName (Jira's host)
	type warning struct {
		destination string
		code        int
	}
	warned := map[warning]bool{}
	spent := map[string]time.Duration{} // by KeyName
	forbidden := map[string]int{}       // answers 403 in a row, by Endpoint
	findings := map[string]map[string]string{}
	asked, most := 0, cmp.Or(s.track.most, trackerMost)
	for _, rm := range rows {
		if ctx.Err() != nil || asked >= most {
			return read, changed
		}
		ex, ok := findExporter(es, rm.Destination)
		host := ex.KeyName()
		if !ok || ex.Type != "jira" || rm.Target != ex.Target() || !export.IsIssueKey(rm.RemoteID) ||
			stopped[ex.Endpoint()] || stopped[host] || now.Before(s.track.pause[host]) || !s.Export.ServerKey(ex) {
			continue
		}
		eng, ok := s.Index.Engagement(rm.Eng)
		if !ok || !trackDue(rm, eng.Archived, now) {
			continue
		}
		if findings[rm.Eng] == nil {
			if findings[rm.Eng], err = s.Index.Titles(rm.Eng); err != nil {
				continue
			}
		}
		if _, ok := findings[rm.Eng][rm.Finding]; !ok {
			continue // moved to another engagement, or deleted by a push
		}
		asked++
		start := time.Now()
		st, err := s.Export.JiraStatus(ctx, ex, rm.RemoteID)
		if ctx.Err() != nil {
			return read, changed // cut off by the stop: says nothing about the issue
		}
		if spent[host] += time.Since(start); spent[host] >= cmp.Or(s.track.host, trackerHost) {
			stopped[host] = true
		}
		if err != nil {
			code := export.StatusCode(err)
			refused := export.KeyRefused(err)
			switch {
			case refused:
				stopped[ex.Endpoint()] = true
			case code == http.StatusForbidden:
				if forbidden[ex.Endpoint()]++; forbidden[ex.Endpoint()] >= cmp.Or(s.track.forbidden, trackerForbidden) {
					stopped[ex.Endpoint()] = true
				}
			case code == http.StatusTooManyRequests, code >= 500, code == 0 && !errors.Is(err, export.ErrNoStatus):
				stopped[host] = true
				if wait := export.RetryAfter(err); wait > 0 {
					if s.track.pause == nil {
						s.track.pause = map[string]time.Time{}
					}
					s.track.pause[host] = now.Add(time.Since(began) + wait)
				}
			}
			// after these two every other issue of it fails as well; after any
			// other error the issue goes to the end, or it could be the first one
			// of every pass and hold up the rest
			if code != http.StatusUnauthorized && code != http.StatusTooManyRequests {
				if _, err := d.SetExportTried(rm, at); err != nil {
					s.log().Error("tracker: a status is not stored", "eng", rm.Eng, "finding", rm.Finding, "destination", ex.ID, "err", err)
					return read, changed
				}
			}
			if w := (warning{ex.ID, code}); !warned[w] {
				warned[w] = true
				// two calls: a message is a constant (TestOneLogger)
				args := []any{"destination", ex.ID, "code", code}
				if code == 0 { // no answer, or none that is understood
					args = append(args, "err", err)
				}
				if refused {
					s.log().Warn("tracker: the server's key was refused", args...)
				} else {
					s.log().Warn("tracker: a status was not read", args...)
				}
			}
			continue
		}
		read++
		forbidden[ex.Endpoint()] = 0
		was := rm
		rm.Status, rm.StatusCat, rm.StatusRead = st.Name, st.Category, at
		stored, err := d.SetExportStatus(rm)
		if err != nil {
			s.log().Error("tracker: a status is not stored", "eng", rm.Eng, "finding", rm.Finding, "destination", ex.ID, "err", err)
			return read, changed
		}
		if stored && (rm.Status != was.Status || rm.StatusCat != was.StatusCat) {
			changed++
			s.Events.Publish(events.Event{Eng: rm.Eng, Fid: rm.Finding, Kind: events.Tracker})
		}
	}
	return read, changed
}

// trackView is a finding's Jira issue as a page shows it. Status is "" while it
// was never read, and Class the colour of its tag: "" (none), "warn",
// "status-ok" or "bad".
type trackView struct{ Key, URL, Status, Class string }

// trackOf is what a page shows of rm, a Jira issue. A category that is not
// known has no colour.
func trackOf(rm db.ExportRemote) *trackView {
	v := &trackView{Key: rm.RemoteID, URL: rm.URL, Status: rm.Status}
	switch rm.StatusCat {
	case "indeterminate":
		v.Class = "warn"
	case "done":
		v.Class = "status-ok"
	case export.StatusNotFound:
		v.Status, v.Class = "not found", "bad"
	}
	return v
}

// tracked is the Jira issue the finding was sent to last; nil without one.
func (s *Server) tracked(ref store.FindingRef) *trackView {
	d := s.Store.DB()
	if d == nil {
		return nil
	}
	l, err := d.Trackers(ref.EngID, ref.F.Meta.ID)
	if err != nil {
		s.log().Error("the finding's Jira issue is not read", "eng", ref.EngID, "finding", store.LogID(ref.F.Meta.ID), "err", err)
		return nil
	}
	for _, rm := range l {
		if export.IsIssueKey(rm.RemoteID) {
			return trackOf(rm)
		}
	}
	return nil
}

// trackedIn is tracked for every finding of an engagement, by ID.
func (s *Server) trackedIn(eng string) (map[string]*trackView, error) {
	d := s.Store.DB()
	if d == nil {
		return nil, nil
	}
	l, err := d.TrackersOf(eng)
	if err != nil {
		return nil, err
	}
	out := map[string]*trackView{}
	for _, rm := range l { // the newest first
		if out[rm.Finding] == nil && export.IsIssueKey(rm.RemoteID) {
			out[rm.Finding] = trackOf(rm)
		}
	}
	return out, nil
}

// trackerKey stands for what the finding's head shows of v, nil too.
func trackerKey(v *trackView) string {
	if v == nil {
		v = &trackView{}
	}
	return store.BodyHash(v.Key + "\x00" + v.URL + "\x00" + v.Status + "\x00" + v.Class)
}

// trackDue reports whether the status of rm's issue is to be read at now.
func trackDue(rm db.ExportRemote, archived bool, now time.Time) bool {
	tried, err := time.Parse(time.RFC3339, rm.StatusTried)
	if err != nil {
		return true // never
	}
	wait := trackerEvery
	if archived || rm.StatusCat == "done" || rm.StatusCat == export.StatusNotFound {
		wait = trackerDaily
	}
	age := now.Sub(tried)
	return age >= wait-trackerSlack || age < -trackerSlack // the clock was set back
}
