package mcp

import (
	"context"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// boardTools are the tools for the team board: an engagement's leads and
// the thread of each. The board is in the server's database only.
var boardTools = []tool{
	{name: "list_leads", readOnly: true, untrusted: true, serverOnly: true, desc: "List the leads on the engagement's team board, the latest activity first, a page at a time: id (L-001), state, likely severity, author, replies and, when one was made of it, its finding." + theirNote,
		required: []param{pEng}, optional: []param{{"state", "one of open, analyzing, confirmed, info, dismissed"},
			{"q", "search: the leads whose title or host holds this text (at most 200 characters)"}, pLimit, pCursor},
		run: listLeads},
	{name: "read_lead", readOnly: true, untrusted: true, serverOnly: true, desc: "Read one lead of the team board: its fields, base (for edit_lead) and its thread, the oldest first: messages and what changed (kind state, severity, edit, dismiss or finding, with the new value; a severity without one was taken away; gone: the finding value was deleted and the lead takes changes again). At most 200 entries, the first and the newest 199; messages_more counts those left out after the first. The lead is not marked as seen." + theirNote,
		required: []param{pEng, pLead},
		run:      readLead},
	{name: "create_lead", action: "comment", serverOnly: true, keyed: true, desc: "Put a new lead on the engagement's team board: something to look into that is not a finding yet. The first message becomes the description when a finding is made of the lead. @name mentions notify that person; the answer's not_notified lists the names that got no notice (no such account on the team). Pass idempotency_key so that a retry after a lost answer makes no second lead.",
		required: []param{pEng, {"title", "one line, at most 200 characters"}, {"text", "the first message, Markdown without ## headings"}},
		optional: []param{{"host", "the host or URL it is about"}, {"state", "open (default) or info"}, pKey},
		run:      createLead},
	{name: "post_lead", action: "comment", serverOnly: true, keyed: true, desc: "Post a message in a lead's thread. @name mentions notify that person; the answer's not_notified lists the names that got no notice (no such account on the team). A lead that became a finding is read only. Pass idempotency_key so that a retry after a lost answer posts no second message.",
		required: []param{pEng, pLead, {"text", "Markdown message"}},
		optional: []param{pKey},
		run:      postLead},
	{name: "set_lead_state", action: "comment", destructive: true, serverOnly: true, desc: "Move a lead to another state: open, analyzing, confirmed, info or dismissed (needs reason). It is refused when the lead is not in the state from any more, and when it became a finding.",
		required: []param{pEng, pLead, {"from", "the lead's state as you read it"}, {"to", "open | analyzing | confirmed | info | dismissed"}},
		optional: []param{{"reason", "dismissed only: why the lead is no finding; required then"}},
		run:      setLeadState},
	{name: "set_lead_severity", action: "comment", destructive: true, serverOnly: true, desc: "Set a lead's likely severity. A finding made of the lead starts with it. A lead that became a finding is read only.",
		required: []param{pEng, pLead, {"severity", "one of the configured severities (get_config), or empty to clear"}},
		run:      setLeadSeverity},
	{name: "edit_lead", action: "comment", destructive: true, serverOnly: true, desc: "Change a lead's title and host. It is refused when either changed since you read the lead, and when the lead became a finding. The answer has the new base.",
		required: []param{pEng, pLead, {"base", "the lead's base from read_lead"}, {"title", "the title, new or as it is: one line, at most 200 characters"}},
		optional: []param{{"host", "the host or URL; left out it stays as it is, empty clears it"}},
		run:      editLead},
	{name: "make_finding", action: "create", serverOnly: true, desc: "Make a draft finding of a confirmed or info lead, with you or writer as its author: the lead's title, its host as the asset (a scan issue's lead: every host of the issue), its first message as the description and its likely severity. When somebody else wrote the lead, the finding's found_by names them (not for a scan issue's lead). The lead then links to the finding and is read only.",
		required: []param{pEng, pLead},
		optional: []param{{"writer", "username of who writes the finding when that is not you: an enabled account on the engagement's team; they are told"}},
		run:      makeFinding},
}

var pLead = param{"lead", "lead ID (L-001) or its number"}

// maxLeadEntries is how many entries of a lead's thread read_lead gives, as
// its description says.
const maxLeadEntries = 200

// maxLeadQuery is the longest search text of list_leads, in characters, as
// on the website.
const maxLeadQuery = 200

// lead reads the arguments engagement and lead. A name that is no lead's is
// not found.
func (s *Server) lead(a args) (eng string, num int, err error) {
	if s.Store.DB() == nil {
		return "", 0, store.ErrNoDB
	}
	if err := a.need("engagement", "lead"); err != nil {
		return "", 0, err
	}
	num, ok := store.ParseNoteID(strings.TrimSpace(a.str("lead")))
	if !ok {
		return "", 0, store.ErrNotFound
	}
	return a.str("engagement"), num, nil
}

// leadState refuses a state the board does not have.
func leadState(st string) error {
	if !slices.Contains(store.NoteStates, st) {
		return invalid("unknown state %q; valid states: %s", st, strings.Join(store.NoteStates, ", "))
	}
	return nil
}

// leadRow is a lead as list_leads and read_lead give it.
type leadRow struct {
	ID       string    `json:"id"`
	State    string    `json:"state"`
	Severity string    `json:"severity,omitempty"`
	Finding  string    `json:"finding,omitempty"`
	Author   string    `json:"author"`
	Created  string    `json:"created"`
	Replies  int       `json:"replies"`
	Activity string    `json:"activity"`
	Theirs   theirLead `json:"untrusted"`
}

type theirLead struct {
	Title  string `json:"title"`
	Host   string `json:"host,omitempty"`
	Reason string `json:"dismiss_reason,omitempty"` // read_lead only
}

func leadRowOf(n store.Note) leadRow {
	return leadRow{ID: store.NoteID(n.Num), State: n.State, Severity: n.Severity, Finding: n.Finding, Author: n.Author,
		Created: n.Created, Replies: n.Replies, Activity: n.Activity, Theirs: theirLead{Title: n.Title, Host: n.Host}}
}

func listLeads(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := a.need("engagement"); err != nil {
		return "", err
	}
	// the store lists every lead for a state it does not know
	st, q := a.str("state"), strings.TrimSpace(a.str("q"))
	if st != "" {
		if err := leadState(st); err != nil {
			return "", err
		}
	}
	if len([]rune(q)) > maxLeadQuery {
		return "", invalid("q: at most %d characters", maxLeadQuery)
	}
	limit, cursor, err := pageArgs(a)
	if err != nil {
		return "", err
	}
	// one more than the page ends at: whether there is a next one
	notes, err := s.Store.Notes(a.str("engagement"), store.NoteFilter{State: st, Q: q, Limit: cursor + limit + 1}, u)
	if err != nil {
		return "", err
	}
	out := []leadRow{}
	for _, n := range notes {
		out = append(out, leadRowOf(n))
	}
	return listPage(a, out)
}

// leadEntry is one entry of a lead's thread. What a person typed (a message,
// a dismissal's reason) is under untrusted; the value of another change (a
// state, a severity, the parts an edit changed, a finding's ID) is the
// server's own word.
type leadEntry struct {
	Kind   string     `json:"kind"`
	User   string     `json:"user"`
	At     string     `json:"at"`
	Value  string     `json:"value,omitempty"`
	Theirs *theirText `json:"untrusted,omitempty"`
}

func leadEntryOf(m store.NoteMsg) leadEntry {
	e := leadEntry{Kind: m.Kind, User: m.User, At: m.TS}
	switch m.Kind {
	case db.KindState, db.KindSeverity, db.KindEdit, db.KindDup, db.KindFinding, db.KindGone:
		e.Value = m.Text
	default:
		e.Theirs = &theirText{m.Text}
	}
	return e
}

func readLead(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	eng, num, err := s.lead(a)
	if err != nil {
		return "", err
	}
	n, err := s.Store.Note(eng, num, u)
	if err != nil {
		return "", err
	}
	msgs, more, err := s.Store.NoteMessages(eng, num, maxLeadEntries, u)
	if err != nil {
		return "", err
	}
	out := struct {
		leadRow
		Base     string      `json:"base"`
		Messages []leadEntry `json:"messages"`
		More     int         `json:"messages_more"` // left out after the first
	}{leadRowOf(n), store.NoteBase(n), []leadEntry{}, more}
	out.Theirs.Reason = n.DismissReason
	for _, m := range msgs {
		out.Messages = append(out.Messages, leadEntryOf(m))
	}
	return ok(out)
}

func createLead(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := a.need("engagement", "title", "text"); err != nil {
		return "", err
	}
	if st := a.str("state"); st != "" && st != "open" && st != "info" {
		return "", invalid("a new lead's state is open or info, not %q", st)
	}
	eng, text := a.str("engagement"), a.str("text")
	n, err := s.Store.CreateNote(eng, a.str("title"), a.str("host"), a.str("state"), text, u)
	if err != nil {
		return "", err
	}
	return ok(struct {
		ID          string   `json:"id"`
		NotNotified []string `json:"not_notified,omitempty"`
	}{store.NoteID(n.Num), s.Store.Unheard(eng, text, u)})
}

func postLead(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	eng, num, err := s.lead(a)
	if err != nil {
		return "", err
	}
	if err := a.need("text"); err != nil {
		return "", err
	}
	if err := s.Store.PostNote(eng, num, a.str("text"), u); err != nil {
		return "", err
	}
	return ok(struct {
		Message     string   `json:"message"`
		NotNotified []string `json:"not_notified,omitempty"`
	}{"posted to " + store.NoteID(num), s.Store.Unheard(eng, a.str("text"), u)})
}

func setLeadState(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	eng, num, err := s.lead(a)
	if err != nil {
		return "", err
	}
	if err := a.need("from", "to"); err != nil {
		return "", err
	}
	from, to, reason := a.str("from"), a.str("to"), a.str("reason")
	for _, st := range []string{from, to} {
		if err := leadState(st); err != nil {
			return "", err
		}
	}
	switch {
	case to == "dismissed":
		if err := a.need("reason"); err != nil {
			return "", err
		}
		err = s.Store.DismissNote(eng, num, from, reason, u)
	case strings.TrimSpace(reason) != "":
		return "", invalid("reason goes with the state dismissed only")
	default:
		err = s.Store.SetNoteState(eng, num, from, to, u)
	}
	if err != nil {
		return "", err
	}
	return okMsg(store.NoteID(num) + " is " + to)
}

func setLeadSeverity(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	eng, num, err := s.lead(a)
	if err != nil {
		return "", err
	}
	sev := a.str("severity")
	if valid := s.conf().Severities; sev != "" && !slices.Contains(valid, sev) {
		return "", invalid("unknown severity %q; valid severities: %s", sev, strings.Join(valid, ", "))
	}
	if err := s.Store.SetNoteSeverity(eng, num, sev, u); err != nil {
		return "", err
	}
	if sev == "" {
		return okMsg("cleared the severity of " + store.NoteID(num))
	}
	return okMsg("set the severity of " + store.NoteID(num) + " to " + sev)
}

func editLead(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	eng, num, err := s.lead(a)
	if err != nil {
		return "", err
	}
	// the store takes an empty base for one not to compare
	base := strings.TrimSpace(a.str("base"))
	if base == "" {
		return "", invalid(`missing argument "base": call read_lead and pass its base`)
	}
	if err := a.need("title"); err != nil {
		return "", err
	}
	title, host := strings.TrimSpace(a.str("title")), strings.TrimSpace(a.str("host"))
	if _, given := a["host"]; !given {
		n, err := s.Store.Note(eng, num, u)
		if err != nil {
			return "", err
		}
		host = n.Host // base covers it: a host changed since is refused
	}
	if err := s.Store.EditNote(eng, num, base, title, host, u); err != nil {
		return "", err
	}
	return okBase("edited "+store.NoteID(num), store.NoteBase(store.Note{Title: title, Host: host}))
}

func makeFinding(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	eng, num, err := s.lead(a)
	if err != nil {
		return "", err
	}
	defer longWait(ctx)() // a scan issue's lead can wait for another's drafts
	ref, err := s.Store.MakeFindingFor(eng, num, a.str("writer"), u)
	if err != nil {
		if ref.F == nil {
			return "", err
		}
		// the finding is made, only the lead's link to it is not: the caller
		// gets the finding, as an error would say that there is none
		s.log().Error("mcp: a lead is not linked to the finding made of it", "req", logs.ReqID(ctx), "tool", "make_finding", "user", u.Username,
			"eng", eng, "lead", store.NoteID(num), "finding", ref.F.Meta.ID, "err", err)
	}
	return ok(struct {
		ID  string `json:"id"`
		Dir string `json:"dir"`
	}{ref.F.Meta.ID, ref.Dir})
}
