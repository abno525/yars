package web

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

func (s *Server) goEngagement(w http.ResponseWriter, r *http.Request) {
	eng := r.URL.Query().Get("eng")
	if !store.ValidID(eng) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/e/"+eng, http.StatusSeeOther)
}

var columns = []struct{ Key, Label string }{
	{"id", "ID"}, {"title", "Title"}, {"severity", "Severity"}, {"cvss", "CVSS"}, {"status", "Status"}, {"chat", "Chat"}, {"author", "Author"}, {"reviewers", "Reviewers"},
}

func (s *Server) engagement(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	p, err := s.engPage(r, eng, nil)
	if err != nil {
		s.fail(w, err)
		return
	}
	if r.Header.Get("HX-Request") == "true" {
		if r.URL.Query().Has("offset") {
			s.exec(w, "engagement.html", "finding_rows", p)
			return
		}
		if r.Header.Get("HX-Trigger") == "findings" {
			// the list refreshing itself (live): the progress panel too
			p.BarsOOB = true
			s.exec(w, "engagement.html", "findings_ran", p)
			return
		}
		s.exec(w, "engagement.html", "findings", p)
		return
	}
	if s.Git != nil {
		p.CloneURL = s.gitBase(r) + "/git/e/" + p.Eng.ID
	}
	if err := s.tabsFor(p, "findings"); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "engagement.html", p)
}

// engPage is an engagement's findings list as the URL's query filters and
// sorts it, with the bulk bar of an open engagement. The keep rows (those a
// bulk run just changed) stay in the list whatever their status now, and the
// first page runs long enough to show them.
func (s *Server) engPage(r *http.Request, eng string, keep map[string]bool) (*page, error) {
	p, err := s.base(r, eng)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	if keep == nil {
		// a Load more after a run: the same list as the run's page
		for _, d := range q["keep"] {
			if store.ValidID(d) && len(keep) < maxBulkIDs {
				if keep == nil {
					keep = map[string]bool{}
				}
				keep[d] = true
			}
		}
	}
	drawn := q.Get("retest") // Load more: whether its list has the Retest column
	q.Del("keep")            // filter, sort and bar links start a fresh list
	q.Del("retest")
	// the search, trimmed and cut, travels in every link as it is used
	text := searchText(q.Get("q"))
	setOrDel(q, "q", text)
	setOrDel(q, "found_by", q.Get("found_by")) // the select sends an empty one for everybody
	// the status filter is the shown state: signed off apart from verification
	query := index.Query{EngID: eng, Shown: q.Get("status"), Severity: q.Get("severity"),
		Author: q.Get("author"), Finder: q.Get("found_by"), Sort: q.Get("sort"), Desc: q.Get("desc") == "1", Keep: keep, Text: text}
	rows, err := s.Index.Rows(query)
	if err != nil {
		return nil, err
	}
	mk := func(mod func(url.Values)) string {
		v := url.Values{}
		for k, x := range q {
			v[k] = x
		}
		v.Del("offset")
		mod(v)
		if e := v.Encode(); e != "" {
			return "/e/" + eng + "?" + e
		}
		return "/e/" + eng
	}
	// one page of the filtered, sorted rows; "Load more" appends the next
	off, _ := strconv.Atoi(q.Get("offset"))
	off = min(max(off, 0), len(rows))
	end := min(off+s.pageSize, len(rows))
	for i := end; i < len(rows); i++ {
		if keep[rows[i].Dir] {
			end = i + 1
		}
	}
	p.Rows, p.Offset, p.MoreN = rows[off:end], off, min(s.pageSize, len(rows)-end)
	p.ListURL = mk(func(url.Values) {})
	p.Q, p.SearchURL = text, mk(func(v url.Values) { v.Del("q") })
	p.Finder, p.FinderURL = query.Finder, mk(func(v url.Values) { v.Del("found_by") })
	if p.Finders, err = s.findersOf(eng, query.Finder); err != nil {
		return nil, err
	}
	p.LiveURL = "/events?" + url.Values{"eng": {eng}}.Encode()
	// the Retest column is decided from the whole engagement, not the rows
	// here, so that a filter and the live refresh have it too
	if p.Outcomes, err = s.outcomes(r, eng); err != nil {
		return nil, err
	}
	p.RetestCol = len(p.Outcomes) > 0
	if q.Has("offset") && drawn != "" {
		// rows for a list drawn earlier: its columns, whatever ended since
		p.RetestCol = drawn == "1"
	}
	if end < len(rows) {
		p.MoreURL = mk(func(v url.Values) {
			v.Set("offset", strconv.Itoa(end))
			v.Set("retest", map[bool]string{true: "1", false: "0"}[p.RetestCol])
			for _, d := range slices.Sorted(maps.Keys(keep)) {
				v.Add("keep", d)
			}
		})
	}
	if p.Summary, err = s.Index.Summary(eng); err != nil {
		return nil, err
	}
	p.Bars = barsOf(p.Summary)
	f := s.flow()
	// the workflow's own states, in its order (the simple one: no
	// verification, no signed off), so the digits follow them
	for _, st := range append([]string{""}, f.ShownAll()...) {
		label, n, key := workflow.StatusTitle(st), p.Summary.ByShown[st], st
		if st == "" {
			label, n, key = "All", p.Summary.Total, "all"
		}
		// the key names the link's id (flt-…), so focus stays on it after the swap
		p.StatusFilters = append(p.StatusFilters, link{Key: key, Label: label, Active: st == query.Shown, Count: n,
			URL: mk(func(v url.Values) { setOrDel(v, "status", st) }), Keys: filterKey(len(p.StatusFilters))})
	}
	cols := columns
	if p.Eng.Type == "retest" {
		p.IsRetest = true
		cols = append(append(slices.Clone(columns[:5]), struct{ Key, Label string }{"result", "Result"}), columns[5:]...)
		p.Source = s.sourceOf(p)
	}
	if p.RetestCol {
		i := slices.IndexFunc(cols, func(c struct{ Key, Label string }) bool { return c.Key == "chat" }) // after Status, or Result
		cols = slices.Insert(slices.Clone(cols), i, struct{ Key, Label string }{"retest", "Retest"})
	}
	if !f.HasReviewers() {
		// no reviewers: no Reviewers column (finding_rows leaves its cell out)
		cols = slices.DeleteFunc(slices.Clone(cols), func(c struct{ Key, Label string }) bool { return c.Key == "reviewers" })
	}
	for _, c := range cols {
		c := c
		if c.Key == "retest" { // the list is not sorted by it: no link
			p.Columns = append(p.Columns, link{Key: c.Key, Label: c.Label})
			continue
		}
		active := c.Key == query.Sort || (query.Sort == "" && c.Key == "id")
		desc := active && !query.Desc
		if c.Key == "chat" && !active {
			desc = true // most open threads first
		}
		p.Columns = append(p.Columns, link{Key: c.Key, Label: c.Label, Active: active, Desc: query.Desc,
			URL: mk(func(v url.Values) {
				v.Set("sort", c.Key)
				setOrDel(v, "desc", map[bool]string{true: "1"}[desc])
			})})
	}
	if !p.Eng.Archived {
		v := url.Values{}
		for k, x := range q {
			v[k] = x
		}
		v.Del("offset")
		p.Bulk = s.bulkBarFor(p.User, eng, v.Encode(), p.Rows)
	}
	return p, nil
}

// findersOf are the people who found eng's findings, withdrawn ones too, and
// chosen, the one the list is filtered by, who may have found nothing.
func (s *Server) findersOf(eng, chosen string) ([]string, error) {
	var out []string
	for _, status := range []string{"", workflow.Withdrawn} {
		rows, err := s.Index.Rows(index.Query{EngID: eng, Status: status})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r.Finders) > 0 {
				out = append(out, r.Finders...)
			} else {
				out = append(out, r.Author)
			}
		}
	}
	out = append(out, chosen)
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(n string) bool { return n == "" }), nil
}

// maxSearch is the longest search the findings list and the Search page take,
// in characters.
const maxSearch = 200

// searchText is the text typed into a search box as it is used: trimmed and
// cut to maxSearch.
func searchText(q string) string {
	q = strings.TrimSpace(q)
	if r := []rune(q); len(r) > maxSearch {
		q = strings.TrimSpace(string(r[:maxSearch]))
	}
	return q
}

func setOrDel(v url.Values, k, val string) {
	if val == "" {
		v.Del(k)
	} else {
		v.Set(k, val)
	}
}
