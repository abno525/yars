package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// SentItem is what became of one finding in an export (stored as JSON in the
// export history).
type SentItem struct {
	ID     string `json:"id"`
	Dir    string `json:"dir"`
	Author string `json:"author"`
	SentAs string `json:"sent_as"` // the author (own key), "server" or "" (a file)
	OK     bool   `json:"ok"`
	Marked bool   `json:"marked"`
	Error  string `json:"error,omitempty"` // why it is not sent, or not marked
	URL    string `json:"url,omitempty"`
	Action string `json:"action,omitempty"` // created | updated (a page or issue)
	Note   string `json:"note,omitempty"`   // what else to know of it: its earlier issue was not found
	// Retried: a failed finding sent again by a later send, never twice
	Retried bool `json:"retried,omitempty"`
}

// Retryable: failed and not sent again since.
func (it SentItem) Retryable() bool { return !it.OK && !it.Retried }

// SentItems is refs as the items of an export that shares one outcome, a file:
// all arrived, or none for err.
func SentItems(refs []FindingRef, err error) []SentItem {
	items := make([]SentItem, len(refs))
	for i, ref := range refs {
		items[i] = SentItem{ID: ref.F.Meta.ID, Dir: ref.Dir, Author: ref.F.Meta.Author, OK: err == nil}
		if err != nil {
			items[i].Error = err.Error()
		}
	}
	return items
}

// NotMarked is the item's Error for a finding that arrived and that
// MarkExported refused with err: the reason when it is one of the rules, and no
// other, which can name a path of the server.
func NotMarked(err error) string {
	const s = "not marked reported"
	if d := (*workflow.Denied)(nil); errors.As(err, &d) || errors.Is(err, ErrArchived) {
		return s + ": " + err.Error()
	}
	return s
}

// Exported is an export that ended: By sent Items of Eng to Dest (a
// destination's ID, or "download:" and what was downloaded).
type Exported struct {
	By        config.User
	Eng, Dest string
	Items     []SentItem
	// Withdrawn is how many withdrawn findings the report lists: the audit line
	// alone says it, as they are not sent.
	Withdrawn int
	Err       error // why there is no file; an item has its own
}

// RecordExport writes the export history and the audit line, and tells the
// subscribers of one that went to a destination. It returns the history's id,
// 0 without a database.
func (s *Store) RecordExport(x Exported) int64 {
	if s.db == nil {
		return 0
	}
	by := x.By.Username
	rec := db.ExportRecord{By: by, Eng: x.Eng, Destination: x.Dest, OK: true}
	if x.Err != nil { // a report without findings has no item that says it
		rec.OK, rec.Error = false, x.Err.Error()
	}
	var sentAs []string
	for _, it := range x.Items {
		if !it.OK {
			rec.OK = false
			if rec.Error == "" {
				rec.Error = it.Error
			}
		}
		if rec.URL == "" {
			rec.URL = it.URL
		}
		if it.SentAs != "" && !slices.Contains(sentAs, it.SentAs) {
			sentAs = append(sentAs, it.SentAs)
		}
	}
	rec.SentAs = strings.Join(sentAs, ", ")
	b, _ := json.Marshal(x.Items)
	rec.Findings = string(b)
	id, err := s.db.AddExport(rec)
	if err != nil {
		s.Log().Error("export: the history entry is not written", "eng", x.Eng, "user", by, "err", err)
	}
	detail := fmt.Sprintf("%s, %d findings", strings.TrimPrefix(x.Dest, "download:"), len(x.Items))
	if x.Withdrawn > 0 {
		detail += fmt.Sprintf(", %d withdrawn", x.Withdrawn)
	}
	s.db.AuditLogged(s.Log(), by, "export", x.Eng, detail)
	if !strings.HasPrefix(x.Dest, "download:") { // sent to a destination
		ev := Event{Kind: EventExport, Actor: by, Token: x.By.Token, Eng: x.Eng, Destination: x.Dest, OK: rec.OK, Error: rec.Error, URL: rec.URL}
		for _, it := range x.Items {
			ev.Findings = append(ev.Findings, it.ID)
		}
		s.Emit(ev)
	}
	return id
}
