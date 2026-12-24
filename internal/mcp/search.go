package mcp

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// maxSearch is the longest text search takes, in characters, as the Search
// page's.
const maxSearch = 200

// searchTools are the tools over every engagement's findings.
var searchTools = []tool{
	{name: "search", readOnly: true, untrusted: true, desc: "Search the findings of every engagement you can open, a page at a time: those that hold every word of q in their sections, title, ID, details, assets, CWE, OWASP and CVE IDs or CVSS reasons. Those with every word in the title come first, then the newest engagement. Each has its engagement, id, dir, status, severity, where the word is (section with the section's name, details, assets, references, cvss or title) and, under untrusted, its title, the engagement's name and the text around the word. where is left out when the finding's file cannot be read. On the server the copies in a retest are not searched." + onClone + " The status filter is refused there, and withdrawn findings and the copies in a retest are in the list." + theirNote,
		required: []param{{"q", "the words, in any case and order, at most 200 characters; words between double quotes stay together"}},
		optional: []param{{"engagement", "search this engagement only"}, {"status", "one of draft, verification, complete, reported, withdrawn (withdrawn findings are listed only with this filter)"}, pLimit, pCursor},
		simple:   &toolText{params: map[string]string{"status": "one of draft, complete, reported, withdrawn (withdrawn findings are listed only with this filter)"}},
		run:      search},
}

// searchRow is a finding search found.
type searchRow struct {
	Engagement   string      `json:"engagement"`
	ID           string      `json:"id"`
	Dir          string      `json:"dir"`
	Status       string      `json:"status"`
	Severity     string      `json:"severity,omitempty"`
	WithdrawType string      `json:"withdraw_type,omitempty"`
	Where        string      `json:"where,omitempty"` // "" when the file cannot be read
	Section      string      `json:"section,omitempty"`
	Theirs       theirSearch `json:"untrusted"`
}

type theirSearch struct {
	Title   string `json:"title"`
	Name    string `json:"name"`              // the engagement's
	Section string `json:"section,omitempty"` // one the configuration does not name
	Text    string `json:"text,omitempty"`    // around the word
}

// visible are the engagements u can open with the call's token (nil: all).
func (s *Server) visible(ctx context.Context, u config.User) (map[string]bool, error) {
	vis, err := s.Store.Visible(u)
	if err != nil {
		return nil, err
	}
	if tk, ok := tokenFrom(ctx); ok && tk.Restricted() {
		both := map[string]bool{}
		for _, e := range tk.Engagements {
			both[e] = vis == nil || vis[e]
		}
		vis = both
	}
	return vis, nil
}

func search(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("q"); err != nil {
		return "", err
	}
	q := strings.TrimSpace(a.str("q"))
	if utf8.RuneCountInString(q) > maxSearch {
		return "", invalid("q is at most %d characters", maxSearch)
	}
	words := index.Words(q)
	if len(words) == 0 {
		return "", invalid("q has no word")
	}
	status, valid := a.str("status"), s.flow().AllStatuses()
	if status != "" && !slices.Contains(valid, status) {
		return "", invalid("unknown status %q; valid statuses: %s", status, strings.Join(valid, ", "))
	}
	eng := a.str("engagement")
	if eng != "" {
		if _, err := s.Store.Engagement(eng); err != nil {
			return "", err
		}
	}
	clone := s.Store.DB() == nil // it knows no status, as in list_findings
	if clone && status != "" {
		return "", store.ErrNoDB
	}
	vis, err := s.visible(ctx, u)
	if err != nil {
		return "", err
	}
	found, err := s.Index.Search(words, eng, vis)
	if err != nil {
		return "", err
	}
	found = slices.DeleteFunc(found, func(r index.Row) bool {
		if status == "" {
			return !workflow.Active(r.Status)
		}
		return r.Status != status
	})
	rows, next, err := page(a, found)
	if err != nil {
		return "", err
	}
	es, err := s.Store.ListEngagements()
	if err != nil {
		return "", err
	}
	names := map[string]string{}
	for _, e := range es {
		names[e.ID] = e.Name
	}
	out := []searchRow{}
	for _, r := range rows {
		x := s.searchRowOf(r, words)
		x.Theirs.Name = names[r.EngID]
		if clone {
			x.Status = statusUnknown
		}
		out = append(out, x)
	}
	return list(out, next)
}

// searchRowOf is the row of r, which the words were found in. The text comes
// from the file: one that cannot be read now has none.
func (s *Server) searchRowOf(r index.Row, words []string) searchRow {
	x := searchRow{Engagement: r.EngID, ID: r.ID, Dir: r.Dir, Status: r.Status, Severity: r.Severity}
	x.Theirs.Title = r.Title
	if r.Meta != nil && r.Meta.Withdrawn != nil {
		x.WithdrawType = r.Meta.Withdrawn.Type
	}
	secs, err := s.Store.SectionsOf(r.EngID, r.Dir)
	if err != nil {
		return x
	}
	hit := index.FindHit(r, secs, words)
	x.Where = hit.Kind
	if hit.Kind == index.HitRefs {
		x.Where = "references" // as read_finding names them
	}
	x.Section, x.Theirs.Section = s.sectionOf(hit.Name)
	for _, p := range hit.Parts {
		x.Theirs.Text += p.Text
	}
	return x
}
