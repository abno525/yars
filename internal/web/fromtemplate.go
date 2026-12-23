package web

import (
	"strconv"

	"github.com/abno525/yars/internal/store"
)

// tplChip is the head's template slot (Slug "": empty).
type tplChip struct {
	Slug, Title string
	Ver         string // "v2", "v2 → v3", the commit's first digits for a version the server does not know, "" for none recorded
	URL         string // "": the template is gone
}

// tplChipOf is the chip of l.
func tplChipOf(l store.TemplateLink) tplChip {
	if l.Slug == "" {
		return tplChip{}
	}
	c := tplChip{Slug: l.Slug, Title: l.Title, URL: "/templates/" + l.Slug}
	if l.Title == "" {
		c.Title, c.URL = l.Slug, ""
	}
	switch {
	case l.Newer():
		c.Ver = "v" + strconv.Itoa(l.N) + " → v" + strconv.Itoa(l.NowN)
	case l.N > 0:
		c.Ver = "v" + strconv.Itoa(l.N)
	case l.Commit != "":
		c.Ver = l.Commit[:8]
	}
	return c
}
