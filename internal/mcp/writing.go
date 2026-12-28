package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// writingTools are MCP v2's new writing tools (M32 task 6).
var writingTools = []tool{
	{name: "mark_notifications_read", desc: "Mark your notifications read: ids (comma-separated, from list_notifications) or all. Your own state: a read-only token may do it; a token limited to some engagements marks only theirs.",
		optional: []param{{"ids", "notification ids, comma-separated"}}, boolArgs: []param{{"all", "every unread notification"}},
		run: markRead},
	{name: "fix_checks", action: "checks", also: "edit", destructive: true, openWorld: true, desc: "Fix with AI: the AI fixes the finding's open check results one by one in the background, answers each result's thread (marked AI) and a check run follows. Needs a finished check run on the current text and an AI provider; drafts and findings in verification only; a token needs run checks and edit findings. Read the outcome with get_check_results and read_chat.",
		required: []param{pEng, pFinding},
		simple:   &toolText{desc: "Fix with AI: the AI fixes the finding's open check results one by one in the background, answers each result's thread (marked AI) and a check run follows. Needs a finished check run on the current text and an AI provider; drafts only; a token needs run checks and edit findings. Read the outcome with get_check_results and read_chat."},
		run:      fixChecks},
	{name: "add_attachment", action: "edit", keyed: true, desc: "Add one file to the finding's attachments, as the website's Add file does: an image (PNG, JPEG, GIF, BMP or WebP; BMP and WebP are stored as PNG), a text file, or a PDF, pcap, ZIP or video file (MP4, MOV, WebM), at most 10 MB; a larger one goes up on the website. The name is made safe, a picture gets the ending of its type, and a name that is taken gets -2, -3 (shot-2.png). The answer has the stored name and the Markdown that shows the file: put it into a section with update_section. An image loses what the camera or a program wrote into it, such as the place and the author. Nothing else is redacted (the website opens Redact first for an image or a text file), so take secrets out of the file before. Pass idempotency_key so that a retry after a lost answer adds no second file.",
		required: []param{pEng, pFinding, {"name", "file name, e.g. login-page.png"}, {"content", "the file in standard base64 with = padding, without line breaks: at most the base64 of 10 MB"}},
		optional: []param{pKey},
		run:      addAttachment},
	{name: "delete_attachment", action: "edit", destructive: true, desc: "Delete one file of the finding's attachments, as the website's Delete does. The git history keeps it. Refused (not_allowed) while a section uses the file: take its link out with update_section first. Refused too while an earlier version is in the history, or while the server holds the file outside git and nothing else points at it: it has to be purged on the website first.",
		required: []param{pEng, pFinding, {"name", "file name from list_attachments"}},
		run:      deleteAttachment},
}

func deleteAttachment(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if err := a.need("name"); err != nil {
		return "", err
	}
	name := a.str("name")
	if err := s.Store.DeleteAttachment(ref.EngID, ref.Dir, name, u); err != nil {
		return "", err
	}
	return okMsg("deleted " + name)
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
