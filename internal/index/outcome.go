package index

import (
	"cmp"
	"strings"
	"time"

	"github.com/abno525/yars/internal/store"
)

// Outcome is how a finished retest of a finding ended: the copy and its
// result, one of workflow.RetestResults.
type Outcome struct {
	EngID, Dir, ID, Result string
	Since                  time.Time // the copy's last workflow event
}

// newer reports whether o is given rather than p: the later one, and at the
// same time always the same one.
func (o Outcome) newer(p Outcome) bool {
	return cmp.Or(o.Since.Compare(p.Since), cmp.Compare(o.EngID, p.EngID), cmp.Compare(o.Dir, p.Dir)) > 0
}

// Outcomes is the latest outcome of each finding of eng that has one, by
// finding ID, from the retests in visible. A retest of a retest counts for the
// first original too.
func (ix *Index) Outcomes(eng string, visible store.Sight) (map[string]Outcome, error) {
	all, err := ix.allOutcomes()
	if err != nil {
		return nil, err
	}
	out := map[string]Outcome{}
	for fid, os := range all[eng] {
		// the viewer's engagements first, the latest of those after: a retest
		// they cannot see does not hide one they can
		for _, o := range os {
			if !visible.Has(o.EngID) {
				continue
			}
			if was, ok := out[fid]; !ok || o.newer(was) {
				out[fid] = o
			}
		}
	}
	return out, nil
}

// allOutcomes is every outcome of every finding, by engagement and finding ID,
// cached per table generation: read only.
func (ix *Index) allOutcomes() (map[string]map[string][]Outcome, error) {
	if err := ix.refresh(); err != nil {
		return nil, err
	}
	ix.mu.RLock()
	gen, engs := ix.gen, ix.engs
	ix.mu.RUnlock()
	ix.sumMu.Lock()
	defer ix.sumMu.Unlock()
	if ix.outGen == gen && ix.outcomes != nil {
		return ix.outcomes, nil
	}
	ix.outcomeBuilds.Add(1)
	ix.outcomes, ix.outGen = outcomesOf(engs), gen
	return ix.outcomes, nil
}

func outcomesOf(engs map[string]*engRows) map[string]map[string][]Outcome {
	out := map[string]map[string][]Outcome{}
	ids := map[string]map[string]*Row{} // the rows of the engagements asked for, by finding ID
	row := func(eng, fid string) *Row {
		rows, ok := ids[eng]
		if !ok {
			rows = map[string]*Row{}
			if e := engs[eng]; e != nil {
				for i := range e.rows {
					if r := &e.rows[i]; rows[r.ID] == nil {
						rows[r.ID] = r
					}
				}
			}
			ids[eng] = rows
		}
		return rows[fid]
	}
	for _, e := range engs {
		for i := range e.rows {
			r := &e.rows[i]
			if !r.IsRetest || r.RetestResult == "" || r.Status != "complete" && r.Status != "reported" {
				continue
			}
			o := Outcome{EngID: r.EngID, Dir: r.Dir, ID: r.ID, Result: r.RetestResult, Since: r.Since}
			// a copy keeps its finding's ID, while a push may rename the folder
			// its source names: the ID in the source's engagement is the original
			// (as the store's copyIn). On from there while that is a copy itself.
			passed := map[string]bool{r.EngID: true}
			for r.IsRetest {
				src, _, _ := strings.Cut(r.Meta.Retest.Source, "/")
				orig := row(src, r.ID)
				if orig == nil || passed[src] {
					break
				}
				passed[src] = true
				if out[src] == nil {
					out[src] = map[string][]Outcome{}
				}
				out[src][r.ID] = append(out[src][r.ID], o)
				r = orig
			}
		}
	}
	return out
}
