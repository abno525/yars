package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// takenID ends the description of both tools: they take no idempotency key,
// since the new engagement's ID is one.
const takenID = " An ID that is taken is refused: after a lost answer look at list_engagements before you call again."

var (
	pNewID = param{"id", "the new engagement's ID: letters, digits, dot, dash, underscore"}
	pStart = param{"start", "first day, YYYY-MM-DD"}
	pEnd   = param{"end", "last day, YYYY-MM-DD"}
)

// engagementTools create engagements: a new pentest, or a retest of one.
var engagementTools = []tool{
	{name: "create_engagement", action: "engagements", serverOnly: true, desc: "Create a new engagement (a pentest) and its team: you and the accounts in team. Directors and admins create engagements." + takenID,
		required: []param{pNewID, {"name", "the engagement's name, one line"}},
		optional: []param{{"client", "the client's name, one line"}, pStart, pEnd, {"team", "comma-separated usernames; you are on the team anyway"}},
		simple:   &toolText{desc: "Create a new engagement (a pentest) and its team: you and the accounts in team." + takenID},
		run:      createEngagement},
	{name: "create_retest", action: "engagements", serverOnly: true, desc: "Start a retest of an engagement: a new engagement with a copy of each picked finding, a fresh draft linked to its original. Only complete and reported findings are retested, and the engagement retested does not change. Only a director starts a retest. The retest's team is the team of the engagement retested and the retester, so a retester who is not on that team gets the copies too." + takenID,
		required: []param{{"engagement", "ID of the engagement to retest"}, pNewID, {"name", "the retest's name, one line"}, {"findings", "comma-separated findings to retest: IDs (F-001) or directory names"}},
		optional: []param{{"client", "the client's name, one line; left out, the retest has none"}, pStart, pEnd, {"retester", "a username: the author of every copy; left out, each copy keeps its finding's author"}},
		simple:   &toolText{desc: "Start a retest of an engagement: a new engagement with a copy of each picked finding, a fresh draft linked to its original. Only complete and reported findings are retested, and the engagement retested does not change. The retest's team is the team of the engagement retested and the retester, so a retester who is not on that team gets the copies too." + takenID},
		run:      createRetest},
}

// limited refuses a call through a token limited to some engagements: the
// new one would be outside them.
func limited(ctx context.Context) error {
	if tk, ok := tokenFrom(ctx); ok && tk.Restricted() {
		return refuse("not_allowed", "not allowed: this token is limited to some engagements")
	}
	return nil
}

// newEngagement is the engagement a call describes.
func newEngagement(a args) store.Engagement {
	trim := func(k string) string { return strings.TrimSpace(a.str(k)) }
	return store.Engagement{ID: trim("id"), Name: trim("name"), Client: trim("client"), Start: trim("start"), End: trim("end")}
}

func createEngagement(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := limited(ctx); err != nil {
		return "", err
	}
	if err := a.need("id", "name"); err != nil {
		return "", err
	}
	e := newEngagement(a)
	team, err := s.Store.NewEngagement(e, strings.Split(a.str("team"), ","), u)
	if err != nil {
		return "", err
	}
	return ok(struct {
		Engagement string   `json:"engagement"`
		Team       []string `json:"team"`
	}{e.ID, team})
}

func createRetest(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := limited(ctx); err != nil {
		return "", err
	}
	if err := a.need("engagement", "id", "name", "findings"); err != nil {
		return "", err
	}
	source := a.str("engagement")
	if _, err := s.Store.Engagement(source); err != nil {
		return "", err
	}
	var dirs []string
	for _, raw := range strings.Split(a.str("findings"), ",") {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		ref, err := s.resolve(source, raw)
		if errors.Is(err, store.ErrNotFound) {
			return "", refuse("not_found", fmt.Sprintf("unknown finding %q", raw)) // which of the list
		}
		if err != nil {
			return "", err
		}
		dirs = append(dirs, ref.Dir)
	}
	e := newEngagement(a)
	if err := s.Store.CreateRetest(e, source, dirs, strings.TrimSpace(a.str("retester")), u); err != nil {
		return "", err
	}
	return ok(struct {
		Engagement string `json:"engagement"`
	}{e.ID})
}
