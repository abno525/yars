package web

import (
	"net/http"
	"strconv"

	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/workflow"
)

// overviewView is the Overview tab: its numbers as tiles and bars only,
// and the client's contacts and the test accounts (none without a database).
type overviewView struct {
	Lists     []teamListView
	Tiles     []tile
	SevTiles  []tile // one per configured severity with its count, then Not Defined for unscored drafts (an empty slot when there are none)
	Bars      boardBars
	OpenTotal int
}

type tile struct {
	Label, Value string
	Slot         bool // an empty place kept for a tile
}

// chartRow is one bar of a chart: W is its share in percent of the
// largest row (the bar's length).
type chartRow struct {
	Key  string
	N    int
	W    string
	Pct  int
	Zero bool
}

// chartOf turns counts into chart rows scaled to the largest.
func chartOf(cs []index.Count) []chartRow {
	top := 0
	for _, c := range cs {
		top = max(top, c.N)
	}
	out := make([]chartRow, 0, len(cs))
	for _, c := range cs {
		r := chartRow{Key: c.Key, N: c.N, Pct: c.Pct, Zero: c.N == 0, W: "0"}
		if top > 0 {
			r.W = pctStr(c.N, top)
		}
		out = append(out, r)
	}
	return out
}

func (s *Server) engOverview(w http.ResponseWriter, r *http.Request) {
	p, err := s.tabPage(r, "overview")
	if err != nil {
		s.fail(w, err)
		return
	}
	sum, err := s.Index.Summary(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	rows, err := s.Index.Rows(index.Query{EngID: p.Eng.ID})
	if err != nil {
		s.fail(w, err)
		return
	}
	v := overviewView{Bars: overviewBars(sum)}
	for _, row := range rows {
		v.OpenTotal += row.OpenThreads
	}
	v.Tiles = []tile{
		{Label: "Findings", Value: strconv.Itoa(sum.Total)}, {Label: "Complete or reported", Value: strconv.Itoa(sum.Done)},
		{Label: "Progress", Value: strconv.Itoa(sum.Progress) + " %"}, {Label: "Open threads", Value: strconv.Itoa(v.OpenTotal)},
	}
	for _, c := range sum.Severities {
		v.SevTiles = append(v.SevTiles, tile{Label: workflow.StatusTitle(c.Key), Value: strconv.Itoa(c.N)})
	}
	if sum.Unscored > 0 {
		v.SevTiles = append(v.SevTiles, tile{Label: "Not Defined", Value: strconv.Itoa(sum.Unscored)})
	} else {
		v.SevTiles = append(v.SevTiles, tile{Slot: true}) // its place kept: nothing moves when one comes
	}
	if s.Store.DB() != nil {
		c, _, err := contactPanel.view(s, w, r)
		if err != nil {
			s.fail(w, err)
			return
		}
		a, _, err := testAccountPanel.view(s, w, r)
		if err != nil {
			s.fail(w, err)
			return
		}
		v.Lists = []teamListView{c, a}
	}
	p.Overview = v
	s.render(w, "eng_overview.html", p)
}
