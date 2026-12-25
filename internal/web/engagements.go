package web

import (
	"html/template"
	"net/http"
	"slices"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// engFilters are the engagements list's segments: key, label. Deleted is for
// who sees every engagement (engList).
var engFilters = []struct{ Key, Label string }{{"", "All"}, {"active", "Active"}, {"archived", "Archived"}, {"deleted", "Deleted"}}

// deletedRow is a deleted engagement in the list: its record, and when it was
// deleted.
type deletedRow struct {
	db.DeletedEngagement
	At template.HTML
}

// engList fills the engagements list: the All / Active / Archived segments
// with counts and the rows the chosen one shows, and for who sees every
// engagement the records of the deleted ones, which count nowhere else: a
// deleted one has no team to ask.
func (s *Server) engList(p *page, show string) error {
	if p.engsErr != nil { // no list rather than an empty one
		return p.engsErr
	}
	filters := engFilters
	if d := s.Store.DB(); d == nil || !s.Store.SeesAll(p.User) {
		filters = engFilters[:3]
	} else if recs, err := d.DeletedEngagements(); err != nil {
		return err
	} else {
		for _, r := range recs {
			p.DeletedRows = append(p.DeletedRows, deletedRow{r, when(r.DeletedAt)})
		}
	}
	if !slices.ContainsFunc(filters, func(f struct{ Key, Label string }) bool { return f.Key == show }) {
		show = ""
	}
	n := map[string]int{"": len(p.Engagements), "deleted": len(p.DeletedRows)}
	for _, e := range p.Engagements {
		if e.Archived {
			n["archived"]++
		} else {
			n["active"]++
		}
	}
	for _, f := range filters {
		u := "/engagements"
		if f.Key != "" {
			u += "?show=" + f.Key
		}
		p.StatusFilters = append(p.StatusFilters, link{Key: f.Key, Label: f.Label, URL: u, Active: f.Key == show, Count: n[f.Key],
			Keys: filterKey(len(p.StatusFilters))})
	}
	p.EngShow = show
	if show == "deleted" {
		return nil
	}
	engs := p.Engagements[:0:0]
	for _, e := range p.Engagements {
		if (show == "active" && e.Archived) || (show == "archived" && !e.Archived) {
			continue
		}
		engs = append(engs, e)
	}
	in, err := s.Store.InEach(p.User)
	if err != nil {
		return err
	}
	if p.EngRows, err = s.engRows(engs); err != nil {
		return err
	}
	for i, e := range engs {
		p.EngRows[i].CanArchive = canManage(in(e.ID))
	}
	return nil
}

// dateRange shows an engagement's dates compactly: "04–07 Nov",
// "28 Nov–03 Dec", "04 Nov"; "—" without a start.
func dateRange(start, end string) string {
	if start == "" {
		return "—"
	}
	a, err := time.Parse("2006-01-02", start)
	if err != nil {
		return start
	}
	b, err := time.Parse("2006-01-02", end)
	switch {
	case err != nil:
		return a.Format("02 Jan")
	case a.Year() == b.Year() && a.Month() == b.Month():
		return a.Format("02") + "–" + b.Format("02 Jan")
	}
	return a.Format("02 Jan") + "–" + b.Format("02 Jan")
}

// engArchive archives (on) or reopens an engagement: directors and its leads. From
// the engagements list (a show field) it goes back to the list and its
// filter, otherwise to the engagement.
func (s *Server) engArchive(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := auth.UserFrom(r.Context())
		eng := r.PathValue("eng")
		if !canManage(s.in(r, eng)) {
			s.fail(w, &workflow.Denied{Reason: "only a director or a lead can archive or reopen an engagement"})
			return
		}
		var err error
		if on {
			err = s.Store.Archive(eng, u)
		} else {
			err = s.Store.Unarchive(eng, u)
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		to := "/e/" + eng
		r.ParseForm()
		if show, ok := r.PostForm["show"]; ok {
			to = "/engagements"
			if v := show[0]; v == "active" || v == "archived" {
				to += "?show=" + v
			}
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
}
