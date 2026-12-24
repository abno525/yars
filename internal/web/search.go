package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// searchView is the Search page (page.Search).
type searchView struct {
	Q                          string
	SearchURL, EngURL, MoreURL string // the page without q, without eng; the next rows
	Filters                    []link
	Eng                        string // the engagement picked ("" = all)
	Engs                       []store.Engagement
	Rows                       []searchRow
	Offset, MoreN              int // MoreN: how many rows MoreURL adds
}

// searchRow is a finding the search found: where it opens (URL), and where
// the word is (Where, "" when the file cannot be read) with the text there.
type searchRow struct {
	index.Row
	EngName, Start, URL, Where, Tip string
	Parts                           []index.Part
}

func (s *Server) routesSearch(mux *http.ServeMux) {
	mux.HandleFunc("GET /search", s.search)
}

// search answers the findings whose text holds every word typed.
func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	p, err := s.base(r, "")
	if err == nil {
		err = p.engsErr
	}
	if err == nil {
		p.Search, err = s.searchFor(p, r.URL.Query())
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Nav = "search"
	switch htmx := r.Header.Get("HX-Request") == "true"; {
	case htmx && r.URL.Query().Has("offset"):
		s.exec(w, "search.html", "search_rows", p.Search)
	case htmx:
		s.exec(w, "search.html", "search_page", p.Search)
	default:
		s.render(w, "search.html", p)
	}
}

// searchFor is the Search page of p's account as the query asks for it. An
// engagement the account cannot open and an unknown status count as not given.
// teamGate lets this address through, so the hits are limited to the account's
// engagements here.
func (s *Server) searchFor(p *page, query url.Values) (searchView, error) {
	v := searchView{Q: searchText(query.Get("q")), Engs: p.Engagements}
	engs := map[string]store.Engagement{}
	for _, e := range p.Engagements {
		engs[e.ID] = e
	}
	if _, ok := engs[query.Get("eng")]; ok {
		v.Eng = query.Get("eng")
	}
	states, status := s.flow().ShownAll(), ""
	if slices.Contains(states, query.Get("status")) {
		status = query.Get("status")
	}
	visible, err := s.Store.Visible(p.User)
	if err != nil {
		return v, err
	}
	words := index.Words(v.Q)
	found, err := s.Index.Search(words, v.Eng, visible)
	if err != nil {
		return v, err
	}
	// every state is counted, whichever is shown; All is without the withdrawn
	counts := map[string]int{}
	var rows []index.Row
	for _, r := range found {
		counts[r.Shown]++
		if workflow.Active(r.Status) {
			counts[""]++
		}
		if r.Shown == status || (status == "" && workflow.Active(r.Status)) {
			rows = append(rows, r)
		}
	}
	for _, st := range append([]string{""}, states...) {
		label, key := workflow.StatusTitle(st), st
		if st == "" {
			label, key = "All", "all"
		}
		v.Filters = append(v.Filters, link{Key: key, Label: label, Active: st == status, Count: counts[st],
			URL: searchURL(v.Q, st, v.Eng, 0), Keys: filterKey(len(v.Filters))})
	}
	v.SearchURL, v.EngURL = searchURL("", status, v.Eng, 0), searchURL(v.Q, status, "", 0)

	off, _ := strconv.Atoi(query.Get("offset"))
	v.Offset = min(max(off, 0), len(rows))
	end := min(v.Offset+s.pageSize, len(rows))
	if end < len(rows) {
		v.MoreURL, v.MoreN = searchURL(v.Q, status, v.Eng, end), min(s.pageSize, len(rows)-end)
	}
	for _, r := range rows[v.Offset:end] {
		v.Rows = append(v.Rows, s.searchRowOf(r, engs[r.EngID], words))
	}
	return v, nil
}

// searchURL is the Search page for these values; empty ones are left out.
func searchURL(q, status, eng string, offset int) string {
	v := url.Values{}
	setOrDel(v, "q", q)
	setOrDel(v, "status", status)
	setOrDel(v, "eng", eng)
	if offset > 0 {
		v.Set("offset", strconv.Itoa(offset))
	}
	if e := v.Encode(); e != "" {
		return "/search?" + e
	}
	return "/search"
}

// searchPlaces are the places of a hit besides the sections: the name the
// row shows and the panel it opens.
var searchPlaces = map[string]struct{ name, panel string }{
	index.HitDetails: {"Details", "#details"},
	index.HitAssets:  {"Assets", "#assets"},
	index.HitRefs:    {"Classification", "#refs"},
	index.HitCVSS:    {"CVSS", "#cvss"},
	index.HitTitle:   {"Title", ""},
}

// searchRowOf is the row of r, a finding of e the words were found in. The
// text comes from the file: one that cannot be read now leaves Where empty
// (no log line: a path holds the title's slug).
func (s *Server) searchRowOf(r index.Row, e store.Engagement, words []string) searchRow {
	row := searchRow{Row: r, EngName: e.Name, Start: e.Start, URL: findingURL(r.EngID, r.Dir)}
	if !workflow.Active(r.Status) {
		row.URL += "?" + sourceParam + "=1" // a merged finding's page leads to its target
	}
	secs, err := s.Store.SectionsOf(r.EngID, r.Dir)
	if err != nil {
		return row
	}
	hit := index.FindHit(r, secs, words)
	if hit.Kind == index.HitSection {
		row.Where = hit.Name
		row.URL += "#s-" + anchor(hit.Name)
	} else {
		place := searchPlaces[hit.Kind]
		row.Where = place.name
		row.URL += place.panel
	}
	row.Parts = hit.Parts
	row.Tip = row.Where + " · "
	for _, part := range hit.Parts {
		row.Tip += part.Text
	}
	return row
}
