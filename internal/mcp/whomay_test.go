package mcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// whoMay is every tool and what a call needs before it runs. A tool that is
// not here fails TestWhoMayIsComplete: say who it is for, then add it.
//
// The second word is whose data it is:
//
//	team  an engagement's: its team, directors and admins who see it
//	own   the account's own, or what every account reads
//
// The rest are the actions a token has to have. A tool that needs another
// action for some arguments has a line for each, with the argument. What the
// store asks on top (author, lead, director, a finding's status) has tests of
// its own.
const whoMay = `
whoami own read
get_config own read
list_engagements own read
create_engagement own engagements
list_templates own read
read_template own read
list_notifications own read
mark_notifications_read own read
search team read

create_retest team engagements
list_team team read
list_findings team read
read_finding team read
create_finding team create
update_section team edit
set_field team edit
set_field:field=reviewers team reviewers
add_reviewer team reviewers
hand_over team edit
merge_finding team status edit
move_finding team status edit

transition:action=submit team submit
transition:action=clear team sign_off
transition:action=sign_off team sign_off
transition:action=approve team approve
transition:action=report team export
transition:action=return team status
transition:action=reopen team status
transition:action=unreport team status
transition:action=revert team status
transition:action=withdraw team status
transition:action=revise team status
transition:action=take_back team status

read_chat team read
add_chat_message team comment
resolve_thread team comment
reopen_thread team comment
list_history team read
diff_finding team read
list_attachments team read
add_attachment team edit

lint_finding team read
lint_finding:all=true team checks
start_check team checks
get_check_results team read
cancel_check team checks
dismiss_check team checks edit
restore_check team checks edit
fix_checks team checks edit

read_report team read
update_report_section team edit
update_scope team edit
read_coverage team read
update_coverage team edit

list_leads team read
read_lead team read
create_lead team comment
post_lead team comment
set_lead_state team comment
set_lead_severity team comment
edit_lead team comment
make_finding team create

list_scan_issues team read
read_scan_issue team read
take_scan_issues team create
take_scan_issues:as=leads team comment
skip_scan_issues team create
add_scan_assets team edit

list_destinations team read
export team export
get_export team read
`

// toolCall is a line of whoMay.
type toolCall struct {
	line    string
	tool    tool
	args    map[string]any // every required argument, about acme
	team    bool
	actions []string
}

func whoMayCalls(t *testing.T) []toolCall {
	t.Helper()
	var cs []toolCall
	for l := range strings.Lines(whoMay) {
		w := strings.Fields(l)
		if len(w) == 0 {
			continue
		}
		if len(w) < 3 || w[1] != "team" && w[1] != "own" {
			t.Fatalf("a line of whoMay: %q", l)
		}
		name, arg, _ := strings.Cut(w[0], ":")
		i := slices.IndexFunc(tools, func(tl tool) bool { return tl.name == name })
		if i < 0 {
			t.Errorf("whoMay has %s, which is no tool", name)
			continue
		}
		c := toolCall{line: w[0], tool: tools[i], args: map[string]any{}, team: w[1] == "team", actions: w[2:]}
		for _, p := range c.tool.required {
			c.args[p.name] = "1"
		}
		if c.team {
			c.args["engagement"] = "acme"
		}
		if k, v, ok := strings.Cut(arg, "="); ok {
			c.args[k] = v
			if v == "true" {
				c.args[k] = true
			}
		}
		cs = append(cs, c)
	}
	return cs
}

// about is c's arguments with another engagement.
func (c toolCall) about(eng string) map[string]any {
	a := map[string]any{}
	for k, v := range c.args {
		a[k] = v
	}
	a["engagement"] = eng
	return a
}

// whoMay has every tool, and says of each that takes an engagement that it is
// a team's.
func TestWhoMayIsComplete(t *testing.T) {
	cs := whoMayCalls(t)
	for _, tl := range tools {
		i := slices.IndexFunc(cs, func(c toolCall) bool { return c.tool.name == tl.name })
		if i < 0 {
			t.Errorf("whoMay does not say who may call %s", tl.name)
			continue
		}
		takes := func(ps []param) bool {
			return slices.ContainsFunc(ps, func(p param) bool { return p.name == "engagement" })
		}
		if has := takes(tl.required) || takes(tl.optional); has != cs[i].team {
			t.Errorf("%s takes an engagement: %v, whoMay has it as a team's: %v", tl.name, has, cs[i].team)
		}
	}
}

// A call is refused, before the tool runs, to an account that is not on the
// team, as if the engagement did not exist; to a token without one of the
// actions; and to a token for other engagements.
func TestWhoMay(t *testing.T) {
	f := newFx(t)
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	out := config.User{Username: "out", Role: "pentester"}
	head, rows := f.lastCommit(), len(f.auditRows())
	for _, c := range whoMayCalls(t) {
		if c.team {
			text, isErr := f.call(out, c.tool.name, c.args)
			if m := object(t, c.line, text); !isErr || m["code"] != "not_found" {
				t.Errorf("%s by an account off the team: %s", c.line, text)
			}
			if gone, _ := f.call(out, c.tool.name, c.about("nope")); gone != text {
				t.Errorf("%s tells an engagement that exists from one that does not:\n%s\n%s", c.line, text, gone)
			}
			other := db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}, Engagements: []string{"beta"}}
			text, isErr = f.callTok(dora, other, c.tool.name, c.args)
			if m := object(t, c.line, text); !isErr || m["code"] != "not_allowed" {
				t.Errorf("%s with a token for beta: %s", c.line, text)
			}
		}
		for _, act := range c.actions {
			if act == db.ScopeRead { // every token reads
				continue
			}
			rest := slices.DeleteFunc(slices.Clone(db.TokenActions), func(a string) bool { return a == act })
			text, isErr := f.callTok(dora, mcpToken(rest...), c.tool.name, c.args)
			if m := object(t, c.line, text); !isErr || m["code"] != "not_allowed" || !strings.Contains(text, "this token may not") {
				t.Errorf("%s with a token that lacks %s: %s", c.line, act, text)
			}
		}
	}
	if f.lastCommit() != head {
		t.Error("a refused call made a commit")
	}
	if n := len(f.auditRows()); n != rows {
		t.Errorf("refused calls left %d rows in the audit log", n-rows)
	}
	// and the actions that are named are enough
	for _, c := range whoMayCalls(t) {
		if err := f.s.gate(WithToken(t.Context(), mcpToken(c.actions...)), alice, c.tool, args(c.args)); err != nil {
			t.Errorf("%s with %v: %v", c.line, c.actions, err)
		}
	}
}
