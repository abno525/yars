package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// read_finding gives a finding's open threads to act on, not its whole
// chat: at most maxOpenThreads threads, the oldest first, and of each the
// last maxThreadReplies replies. What is left out is counted in the answer
// (open_threads_more, replies_more); read_chat pages all of it. Constants,
// not arguments: a caller cannot raise them.
const (
	maxOpenThreads   = 20
	maxThreadReplies = 20
)

// The reading tools of MCP v2 (M32 task 5): who the caller is, the
// structure, the team, a finding's chat, history and attachments, a
// template; and the actions read_finding offers.

var readingTools = []tool{
	{name: "whoami", readOnly: true, desc: "Who you are here: username, role, whether you are an admin, and (over HTTP) your token's actions and engagements (an empty engagement list: every engagement of the account).",
		simple: &toolText{desc: "Who you are here: username, whether you are an admin, and (over HTTP) your token's actions and engagements (an empty engagement list: every engagement of the account)."},
		run:    whoami},
	{name: "get_config", readOnly: true, desc: "The team's structure: the sections and details rows of a finding, the severities, the CVSS version and standard values (any metric may have a written reason; a different value needs one), the statuses, the transition actions and the types of a withdrawal (withdraw_types).",
		run: getConfig},
	{name: "list_team", readOnly: true, serverOnly: true, desc: "The engagement's team: each member's username, the account's role, and engagement_role (reviewer or lead) when the member has a role on this team; the higher of the two counts in this engagement.",
		required: []param{pEng}, optional: []param{pLimit, pCursor},
		simple: &toolText{desc: "The engagement's team: each member's username."},
		run:    listTeam},
	{name: "read_chat", readOnly: true, untrusted: true, serverOnly: true, desc: "The finding's whole chat, oldest first, a page at a time: threads (with replies; an AI reply is marked ai, a check run's thread has kind check) and workflow events; token is the number of the API token a row was written through." + theirNote,
		required: []param{pEng, pFinding}, optional: []param{pLimit, pCursor},
		run: readChat},
	{name: "list_history", readOnly: true, untrusted: true, desc: "The finding's versions, newest first, a page at a time: commit, time, token (the number of the API token the commit was made through), and under untrusted the author's name as the commit has it (ai: made by Fix with AI for that user), the subject and the parts that changed." + theirNote,
		required: []param{pEng, pFinding}, optional: []param{pLimit, pCursor},
		run: listHistory},
	{name: "list_attachments", readOnly: true, desc: "The finding's attachments: name, size, type (image, file or evidence) and whether an earlier version (before a redaction) is still in the history. evidence is a PDF, pcap, ZIP, video or large text file the server keeps outside git: size and sha256 are the file's, and purged says whether it was deleted from the server (left out on a local clone).",
		required: []param{pEng, pFinding}, optional: []param{pLimit, pCursor},
		run: listAttachments},
	{name: "read_template", readOnly: true, untrusted: true, desc: "One finding template's Markdown (front matter and sections) by its slug from list_templates, with its version and commit (left out when the file is not the newest version's). Pass commit for an older version." + theirNote,
		required: []param{{"template", "template slug from list_templates"}}, optional: []param{{"commit", "a version's commit, e.g. template.commit from read_finding"}},
		run: readTemplate},
}

func whoami(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	type token struct {
		Scopes      []string `json:"scopes"`
		Engagements []string `json:"engagements"`
	}
	role := u.Role
	if s.flow().Simple {
		role = "" // no roles: whether one is an admin is the only difference
	}
	out := struct {
		Username string `json:"username"`
		Role     string `json:"role,omitempty"`
		Admin    bool   `json:"admin"`
		Token    *token `json:"token,omitempty"`
	}{u.Username, role, u.IsAdmin, nil}
	if tk, ok := tokenFrom(ctx); ok {
		out.Token = &token{append([]string{}, tk.Scopes...), append([]string{}, tk.Engagements...)}
	}
	return ok(out)
}

func getConfig(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	c, f := s.conf(), s.flow()
	actions := []string{}
	for _, act := range f.Actions() {
		actions = append(actions, string(act))
	}
	actions = append(actions, "revert") // the step back, by status
	return ok(struct {
		Workflow      string            `json:"workflow"` // standard or simple, as yars init set it up
		Sections      []string          `json:"sections"`
		DetailsRows   []string          `json:"details_rows"`
		Severities    []string          `json:"severities"`
		CVSSVersion   string            `json:"cvss_version"`
		Standard      map[string]string `json:"cvss_standard"`
		Statuses      []string          `json:"statuses"`
		Actions       []string          `json:"actions"`
		WithdrawTypes []string          `json:"withdraw_types"`
	}{f.Name(), c.Sections, c.DetailsRows, c.Severities, c.CVSS.Version, c.CVSS.Standard, f.AllStatuses(), actions, workflow.WithdrawTypes})
}

func listTeam(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("engagement"); err != nil {
		return "", err
	}
	if _, err := s.Store.Engagement(a.str("engagement")); err != nil {
		return "", err // a director sees every engagement: an unknown one is still not found
	}
	members, err := s.Store.Members(a.str("engagement"))
	if err != nil {
		return "", err
	}
	roles, there := map[string]string{}, map[string]string{}
	if s.Users != nil && !s.flow().Simple { // the simple workflow has no roles
		for _, x := range s.Users() {
			roles[x.Username] = x.Role
		}
		if there, err = s.Store.DB().TeamRoles(a.str("engagement")); err != nil {
			return "", err
		}
	}
	type member struct {
		Username string `json:"username"`
		Role     string `json:"role,omitempty"`
		There    string `json:"engagement_role,omitempty"` // reviewer or lead
	}
	slices.Sort(members)
	out := []member{}
	for _, m := range members {
		out = append(out, member{m, roles[m], there[m]})
	}
	return listPage(a, out)
}

// stamp is a time as the answers give it (RFC 3339, UTC); "" for none.
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func readChat(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if s.Store.DB() == nil {
		return "", store.ErrNoDB // the chat is the server's, not empty
	}
	msgs, err := s.Store.ChatOf(ref)
	if err != nil {
		return "", err
	}
	// a message's text, and an event's (a return's reason), are other
	// people's: under "untrusted" (untrusted.go)
	type reply struct {
		ID      string    `json:"id"`
		User    string    `json:"user"`
		At      string    `json:"at"`
		AI      bool      `json:"ai,omitempty"`
		Token   int64     `json:"token,omitempty"`   // the API token it was written through
		Edited  string    `json:"edited,omitempty"`  // when its writer last changed the text
		Deleted bool      `json:"deleted,omitempty"` // its writer took it back: no text
		Theirs  theirText `json:"untrusted"`
	}
	type item struct {
		Type       string  `json:"type"` // thread | event
		ID         string  `json:"id"`
		User       string  `json:"user"`
		At         string  `json:"at"`
		Token      int64   `json:"token,omitempty"`
		Section    string  `json:"section,omitempty"`
		Event      string  `json:"event,omitempty"`
		Kind       string  `json:"kind,omitempty"` // check: a check run's thread
		Resolved   bool    `json:"resolved,omitempty"`
		ResolvedBy string  `json:"resolved_by,omitempty"`
		Edited     string  `json:"edited,omitempty"`
		Deleted    bool    `json:"deleted,omitempty"`
		Replies    []reply `json:"replies,omitempty"`
		Theirs     struct {
			Section string `json:"section,omitempty"` // one the configuration does not name
			Text    string `json:"text,omitempty"`
		} `json:"untrusted"`
	}
	out := []item{}
	for _, it := range chat.Timeline(msgs) {
		if e := it.Event; e != nil {
			x := item{Type: "event", ID: e.ID, User: e.User, At: stamp(e.TS), Token: e.Token, Event: e.Event}
			x.Theirs.Text = e.Text
			out = append(out, x)
			continue
		}
		t := it.Thread
		x := item{Type: "thread", ID: t.Root.ID, User: t.Root.User, At: stamp(t.Root.TS), Token: t.Root.Token,
			Kind: t.Root.Kind, Resolved: t.Resolved, ResolvedBy: t.ResolvedBy, Edited: stamp(t.Root.Edited), Deleted: t.Root.Deleted, Replies: []reply{}}
		x.Section, x.Theirs.Section = s.sectionOf(t.Root.Section)
		x.Theirs.Text = t.Root.Text
		for _, r := range t.Replies {
			x.Replies = append(x.Replies, reply{ID: r.ID, User: r.User, At: stamp(r.TS), AI: r.Kind == chat.KindAI, Token: r.Token, Edited: stamp(r.Edited), Deleted: r.Deleted, Theirs: theirText{r.Text}})
		}
		out = append(out, x)
	}
	return listPage(a, out)
}

// versionsOf are the finding's versions, newest first.
func (s *Server) versionsOf(ref store.FindingRef) ([]history.Version, error) {
	repo, err := s.Store.EngRepo(ref.EngID)
	if err != nil {
		return nil, err
	}
	file := path.Join("findings", ref.Dir, "finding.md")
	if s.Store.DB() == nil {
		// a clone: its HEAD moves outside this process too (a pull, a hand
		// commit), which the store's head does not see; read git each time
		return history.Versions(repo, file)
	}
	// cached per engagement HEAD, as the history page does: paging does not
	// start git again
	head, err := s.Store.EngHead(ref.EngID)
	if err != nil {
		return nil, err
	}
	return s.historyCache().Versions(repo, ref.EngID+"/"+ref.Dir, head, file)
}

func listHistory(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	vs, err := s.versionsOf(ref)
	if err != nil {
		return "", err
	}
	idx := make([]int, len(vs))
	for i := range idx {
		idx[i] = i
	}
	pg, next, err := page(a, idx)
	if err != nil {
		return "", err
	}
	// a pushed commit's subject is free text, and so are the names of the
	// parts that changed (a section's name, or the subject again) and the
	// author's name: the pusher sets it, and the push compares the email only
	type version struct {
		Commit string `json:"commit"`
		AI     bool   `json:"ai,omitempty"`
		Token  int64  `json:"token,omitempty"` // the API token its Via trailer names
		Time   string `json:"time"`
		Theirs struct {
			Author  string   `json:"author"`
			Subject string   `json:"subject"`
			Changed []string `json:"changed"`
		} `json:"untrusted"`
	}
	out := []version{}
	for _, i := range pg { // what changed: worked out for the page only
		v := vs[i]
		changed := []string{"created"}
		if i+1 < len(vs) {
			if changed = history.Changed(vs, i); len(changed) == 0 {
				changed = []string{v.Subject}
			}
		}
		who, ai := history.Who(v.Author)
		x := version{Commit: v.Hash, AI: ai, Token: v.Token, Time: stamp(v.Time)}
		x.Theirs.Author, x.Theirs.Subject, x.Theirs.Changed = who, v.Subject, changed
		out = append(out, x)
	}
	return list(out, next)
}

// historyCache keeps findings' versions per engagement HEAD (as the web's
// history page does).
func (s *Server) historyCache() *history.Cache {
	s.histOnce.Do(func() { s.hist = history.NewCache(256) })
	return s.hist
}

func listAttachments(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	as, err := s.Store.AttachmentsOf(ref)
	if err != nil {
		return "", err
	}
	type att struct {
		Name     string `json:"name"`
		Size     int64  `json:"size"`
		Type     string `json:"type"` // image | file | evidence
		Modified string `json:"modified,omitempty"`
		// left out on a clone: the server's database knows it
		InHistory *bool `json:"earlier_version_in_history,omitempty"`
		// evidence only. Purged is left out on a clone: it never has the bytes
		SHA256 string `json:"sha256,omitempty"`
		Purged *bool  `json:"purged,omitempty"`
	}
	out := []att{}
	for _, x := range as {
		y := att{Name: x.Name, Size: x.Size, Type: "file", Modified: stamp(x.ModTime), SHA256: x.SHA256}
		switch {
		case x.Evidence:
			y.Type = "evidence"
		case x.Image:
			y.Type = "image"
		}
		if s.Store.DB() != nil {
			y.InHistory = &x.HasOriginal
			if x.Evidence {
				y.Purged = &x.Purged
			}
		}
		out = append(out, y)
	}
	return listPage(a, out)
}

func readTemplate(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("template"); err != nil {
		return "", err
	}
	t, err := s.Store.Template(a.str("template"))
	if err != nil {
		return "", err
	}
	hs, err := s.Store.TemplateHistories()
	if err != nil {
		return "", err
	}
	var v store.TemplateVersion // the version the answer gives
	if vs, commit := hs[t.Slug], a.str("commit"); commit != "" {
		i := slices.IndexFunc(vs, func(x store.TemplateVersion) bool { return x.Hash == commit })
		if i < 0 {
			return "", refuse("not_found", "unknown version of "+t.Slug)
		}
		if t, err = s.Store.TemplateAt(t.Slug, commit); err != nil {
			return "", err
		}
		v = vs[i]
	} else if len(vs) > 0 {
		// the file can be no version: after a merge, or changed by hand in a
		// clone
		now, err := s.Store.TemplateAt(t.Slug, vs[0].Hash)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		if err == nil && bytes.Equal(now.F.Bytes(), t.F.Bytes()) {
			v = vs[0]
		}
	}
	m := t.F.Meta
	type theirs struct {
		Title    string `json:"title"`
		Markdown string `json:"markdown"`
	}
	return ok(struct {
		Slug     string `json:"slug"`
		Version  int    `json:"version,omitempty"`
		Commit   string `json:"commit,omitempty"`
		Severity string `json:"severity,omitempty"`
		CVSS     string `json:"cvss,omitempty"`
		Theirs   theirs `json:"untrusted"`
	}{t.Slug, v.N, v.Hash, cvss.Derive(m.CVSS, m.Severity), m.CVSS, theirs{m.Title, string(t.F.Bytes())}})
}

// madeFrom is the template a finding was made from: the version it took and
// the newest one, each left out when it is not known.
type madeFrom struct {
	Slug      string `json:"slug"`
	Version   int    `json:"version,omitempty"`
	Commit    string `json:"commit,omitempty"`
	NowN      int    `json:"current_version,omitempty"`
	NowCommit string `json:"current_commit,omitempty"`
	Updated   *bool  `json:"updated,omitempty"`   // a later version changed what a finding takes, and it is not dismissed
	Dismissed int    `json:"dismissed,omitempty"` // the version last dismissed
}

// templateOf is what ref's file says of its template; nil without one. A push
// from before the checks can have put any text there: one that is no template
// name comes back as other.
func (s *Server) templateOf(ref store.FindingRef) (from *madeFrom, other string, err error) {
	l, err := s.Store.TemplateLink(ref)
	if err != nil {
		return nil, "", err
	}
	if l.Slug == "" {
		other, _ = ref.F.Meta.Extra[store.TemplateKey].(string)
		return nil, other, nil
	}
	from = &madeFrom{Slug: l.Slug, Version: l.N, Commit: l.Commit, NowN: l.NowN, NowCommit: l.NowCommit, Dismissed: l.SeenN}
	if l.N > 0 { // else there is nothing to compare
		from.Updated = &l.Updated
	}
	return from, "", nil
}

// writingTools are MCP v2's new writing tools (M32 task 6).
var writingTools = []tool{
	{name: "mark_notifications_read", serverOnly: true, desc: "Mark your notifications read: ids (comma-separated, from list_notifications) or all. Your own state: a read-only token may do it; a token limited to some engagements marks only theirs.",
		optional: []param{{"ids", "notification ids, comma-separated"}}, boolArgs: []param{{"all", "every unread notification"}},
		run: markRead},
	{name: "fix_checks", action: "checks", also: "edit", destructive: true, openWorld: true, serverOnly: true, desc: "Fix with AI: the AI fixes the finding's open check results one by one in the background, answers each result's thread (marked AI) and a check run follows. Needs a finished check run on the current text and an AI provider; drafts and findings in verification only; a token needs run checks and edit findings. Read the outcome with get_check_results and read_chat.",
		required: []param{pEng, pFinding},
		simple:   &toolText{desc: "Fix with AI: the AI fixes the finding's open check results one by one in the background, answers each result's thread (marked AI) and a check run follows. Needs a finished check run on the current text and an AI provider; drafts only; a token needs run checks and edit findings. Read the outcome with get_check_results and read_chat."},
		run:      fixChecks},
	{name: "add_attachment", action: "edit", keyed: true, desc: "Add one file to the finding's attachments, as the website's Add file does: an image (PNG, JPEG, GIF, BMP or WebP; BMP and WebP are stored as PNG), a text file, or a PDF, pcap, ZIP or video file (MP4, MOV, WebM), at most 10 MB; a larger one goes up on the website. The server keeps PDF, pcap, ZIP and video files outside git: a local clone cannot add them. The name is made safe, and a name that is taken gets -2, -3 (shot-2.png). The answer has the stored name and the Markdown that shows the file: put it into a section with update_section. The file is stored as it is sent: it is not redacted (the website opens Redact first for an image or a text file), so take secrets out of it before. Pass idempotency_key so that a retry after a lost answer adds no second file.",
		required: []param{pEng, pFinding, {"name", "file name, e.g. login-page.png"}, {"content", "the file in standard base64 with = padding, without line breaks: at most the base64 of 10 MB"}},
		optional: []param{pKey},
		run:      addAttachment},
}

// addAttachment stores one file sent as base64. Its length is checked
// before it is decoded; the store does the rest, as for the website's
// upload. Never a log line with the file's name or content.
func addAttachment(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if err := a.need("name"); err != nil {
		return "", err
	}
	content := a.str("content")
	if len(content) > base64.StdEncoding.EncodedLen(store.MaxAttachment) {
		return "", store.ErrTooLarge
	}
	data, err := base64.StdEncoding.Strict().DecodeString(content)
	if err != nil {
		return "", invalid("content must be the file in standard base64 with = padding")
	}
	added, err := s.Store.AddFile(ref.EngID, ref.Dir, a.str("name"), bytes.NewReader(data), u)
	if err != nil {
		return "", err
	}
	return ok(struct {
		Name     string `json:"name"`
		Markdown string `json:"markdown"`
	}{added.Name, store.AttachmentMD(added.Name, added.Image)})
}

func markRead(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	d := s.Store.DB()
	if d == nil {
		return "", store.ErrNoDB
	}
	all, _ := a["all"].(bool)
	ids := strings.TrimSpace(a.str("ids"))
	if all == (ids != "") {
		return "", refuse("invalid", "give ids or all (true), one of them")
	}
	tk, hasTok := tokenFrom(ctx)
	if all {
		var engs []string
		if hasTok {
			engs = tk.Engagements
		}
		if err := d.MarkAllReadIn(u.Username, engs); err != nil {
			return "", err
		}
		return okMsg("marked all read")
	}
	var list []int64
	for _, p := range strings.Split(ids, ",") {
		id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64)
		if err != nil || id <= 0 {
			return "", refuse("invalid", fmt.Sprintf("ids must be notification ids from list_notifications, comma-separated (not %q)", strings.TrimSpace(p)))
		}
		if !slices.Contains(list, id) {
			list = append(list, id)
		}
		if len(list) > maxLimit {
			return "", refuse("invalid", fmt.Sprintf("at most %d ids at a time (or all)", maxLimit))
		}
	}
	// every id is checked before any is marked: the caller's own, of the
	// token's engagements
	for _, id := range list {
		n, found, err := d.NotificationByID(u.Username, id)
		if err != nil {
			return "", err
		}
		if !found || (hasTok && !tk.AllowsEng(n.Eng)) {
			return "", refuse("not_found", fmt.Sprintf("no notification %d of yours", id))
		}
	}
	if err := d.MarkReadIDs(u.Username, list); err != nil {
		return "", err
	}
	return okMsg(fmt.Sprintf("marked %d read", len(list)))
}

func fixChecks(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if err := s.Store.StartFix(ref.EngID, ref.Dir, u); err != nil {
		return "", err
	}
	return okMsg("fix started; read get_check_results")
}

// allowedActions are the actions of the finding's status as u could take
// them over MCP now, with the reason transition would give, checked in its
// order: the token, then no database (a clone), the archive, the role,
// status and content gate, and for submit,
// approve, sign off and complete the store's own blocks with the fast rules
// (script and AI rules run at the transition itself). The actions are those
// of the data folder's workflow (AllowedActions reads it from the config).
// A sign-off, an approval and a completion need base.
func (s *Server) allowedActions(ctx context.Context, u config.User, ref store.FindingRef) []workflow.Allowed {
	out := workflow.AllowedActions(u, ref.F.Meta, s.conf())
	tk, hasTok := tokenFrom(ctx)
	// the transition tool as the gate sees it (its own entry would make an
	// initialization cycle: read_finding is in the same table)
	transition := tool{name: "transition", action: "status"}
	for i := range out {
		al := &out[i]
		act := workflow.Action(al.Action)
		if store.SignsOff(act) {
			al.Needs = "base" // transition refuses it without (none of them takes a reason)
		}
		why := ""
		switch need := actionIn(s.flow(), transition, args{"action": al.Action}); {
		case hasTok && !tk.Allows(need):
			why = "this token may not " + labelIn(s.flow(), need) // the gate's, before the tool runs
		case s.Store.DB() == nil:
			why = store.ErrNoDB.Error()
		case s.Store.Archived(ref.EngID):
			why = store.ErrArchived.Error()
		case al.Enabled:
			var err error
			if why, err = s.Store.BlockingNow(ref.EngID, ref.Dir, act, u); err != nil {
				// the transition would fail the same way, and say the same
				if codeOf(err) == "server_error" {
					s.log().Error("mcp: a finding's allowed action is not worked out", "req", logs.ReqID(ctx), "tool", "read_finding", "user", u.Username,
						"action", al.Action, "eng", ref.EngID, "finding", store.LogID(ref.Dir), "err", err)
				}
				why = wording(err)
			}
		}
		if why != "" {
			al.Enabled, al.Reason = false, why
		}
	}
	return out
}
