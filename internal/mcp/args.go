package mcp

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

type args map[string]any

func (a args) str(k string) string {
	v, _ := a[k].(string)
	return v
}

func (a args) need(keys ...string) error {
	for _, k := range keys {
		if strings.TrimSpace(a.str(k)) == "" {
			return invalid("missing argument %q", k)
		}
	}
	return nil
}

// badType names the first required argument of t that is left out, or the
// first declared one whose JSON type is wrong (null included), so it is
// refused instead of read as "" or false. An empty string stays valid.
func (t tool) badType(a args) string {
	for _, p := range t.required {
		if _, ok := a[p.name]; !ok {
			return fmt.Sprintf("missing argument %q", p.name)
		}
	}
	for _, ps := range [][]param{t.required, t.optional} {
		for _, p := range ps {
			v, ok := a[p.name]
			if !ok {
				continue
			}
			_, isStr := v.(string)
			_, isNum := v.(float64) // a JSON number
			switch {
			case p.whole() && !isStr && !isNum:
				return fmt.Sprintf("argument %q must be a whole number", p.name)
			case !p.whole() && !isStr:
				return fmt.Sprintf("argument %q must be a string", p.name)
			}
		}
	}
	for _, p := range t.boolArgs {
		if v, ok := a[p.name]; ok {
			if _, isBool := v.(bool); !isBool {
				return fmt.Sprintf("argument %q must be a boolean", p.name)
			}
		}
	}
	return ""
}

type param struct{ name, desc string }

// whole reports whether p is a whole number: the paging arguments limit and
// cursor. Such an argument is taken as a JSON number or as its digits in a
// string (args.whole).
func (p param) whole() bool { return p.name == pLimit.name || p.name == pCursor.name }

// jsonType is p's type in the tool's schema and the catalogue. limit is an
// integer, so that a client sends a number; cursor stays a string there, as
// every answer's next is one (a number is taken too).
func (p param) jsonType() string {
	if p.name == pLimit.name {
		return "integer"
	}
	return "string"
}

// whole reads argument k as a whole number: a JSON number without a
// fraction, or its digits as a string. given is false when k is left out or
// empty; ok is false when what is given is no such number.
func (a args) whole(k string) (n int, given, ok bool) {
	switch v := a[k].(type) {
	case nil:
		return 0, false, true
	case string:
		if v == "" {
			return 0, false, true
		}
		n, err := strconv.Atoi(v)
		return n, true, err == nil
	case float64:
		if v != math.Trunc(v) || math.Abs(v) > 1<<31 {
			return 0, true, false
		}
		return int(v), true, true
	}
	return 0, true, false
}

type tool struct {
	name, desc string
	// action is what a scoped token needs to call the tool ("" = read);
	// also is a second action it needs too (fix_checks rewrites text: edit)
	action, also string
	// untrusted: the tool's answers carry other people's text, under keys
	// named "untrusted"; its descriptions end with theirNote
	untrusted bool
	// The tool's annotations in tools/list (readOnlyHint, destructiveHint,
	// openWorldHint), set by hand for each tool: a client may skip its
	// confirmation for a read-only tool, so none is derived from the token
	// action. readOnly: no call changes anything. destructive: a call
	// replaces or removes what is there (a tool that only adds says false,
	// since the protocol reads a missing hint as true). openWorld: a call can
	// send text to the AI provider or to a destination outside YARS.
	readOnly, destructive, openWorld bool
	// keyed: the tool takes idempotency_key (pKey), so a retry of a call
	// that wrote gets its answer again instead of writing twice (once)
	keyed    bool
	required []param
	optional []param
	boolArgs []param
	run      func(s *Server, ctx context.Context, u config.User, a args) (string, error)
	// simple is the tool's text in the simple workflow (nil: the same)
	simple *toolText
}

// toolText is a tool's text as the simple workflow words it: its
// description ("" keeps the tool's) and its parameters' by name (one left
// out keeps its own).
type toolText struct {
	desc   string
	params map[string]string
}

// in is t as workflow f words it: the simple workflow's text where t has
// one, else t itself.
func (t tool) in(f workflow.Flow) tool {
	if !f.Simple || t.simple == nil {
		return t
	}
	if t.simple.desc != "" {
		t.desc = t.simple.desc
	}
	reword := func(ps []param) []param {
		out := slices.Clone(ps) // the tool's own stay as they are
		for i, p := range out {
			if d, ok := t.simple.params[p.name]; ok {
				out[i].desc = d
			}
		}
		return out
	}
	t.required, t.optional, t.boolArgs = reword(t.required), reword(t.optional), reword(t.boolArgs)
	return t
}

// actionOf is the token action a call needs: the tool's, except that
// set_field on reviewers needs "reviewers", lint_finding with all=true
// (script and AI rules) needs "checks", and the transition steps that pass
// a finding on need their own: submit "submit", clear (sign_off)
// "sign_off", approve and the simple workflow's complete "approve", and
// marking a finding reported (the delivery to the client) "export". Every
// other step (return, reopen, unreport, revert, withdraw, revise, take
// back) needs "status".
func actionOf(t tool, a args) string {
	if t.name == "set_field" && a.str("field") == "reviewers" {
		return "reviewers"
	}
	if all, _ := a["all"].(bool); t.name == "lint_finding" && all {
		return "checks"
	}
	if act, ok := workflow.ParseAction(a.str("action")); t.name == "transition" && ok {
		switch act {
		case workflow.Report:
			return "export"
		case workflow.Submit:
			return "submit"
		case workflow.Clear:
			return "sign_off"
		case workflow.Approve, workflow.Complete:
			return "approve"
		}
	}
	if t.action == "" {
		return db.ScopeRead
	}
	return t.action
}

// actionIn is actionOf in workflow f. The simple workflow has no reviewers,
// nor a token action for them, for a submit or for a sign-off (Settings ›
// Tokens offers none): set_field on reviewers is an edit there, and submit
// and sign_off are status steps, which the store refuses.
func actionIn(f workflow.Flow, t tool, a args) string {
	act := actionOf(t, a)
	if (act == "reviewers" || act == "submit" || act == "sign_off") && !f.HasReviewers() {
		return t.action
	}
	return act
}

// alsoIn is the second action a call needs in workflow f ("" = none): the
// tool's, and for a new finding with reviewers the one that assigns them.
func alsoIn(f workflow.Flow, t tool, a args) string {
	if t.name == "create_finding" && f.HasReviewers() && len(usernames(a.str("reviewers"))) > 0 {
		return "reviewers"
	}
	return t.also
}

var actionLabel = map[string]string{"read": "read", "create": "create findings", "edit": "edit findings",
	"comment": "comment or resolve", "submit": "submit findings", "sign_off": "sign off findings", "approve": "approve findings",
	"status": "change status", "reviewers": "assign reviewers", "checks": "run checks", "export": "export",
	"engagements": "create engagements"}

// labelIn is a token action as a refusal names it in workflow f: approve
// is complete in the simple workflow.
func labelIn(f workflow.Flow, act string) string {
	if f.Simple && act == "approve" {
		return "complete findings"
	}
	return actionLabel[act]
}

func (t tool) schema() map[string]any {
	props := map[string]any{}
	var req []string
	for _, p := range t.required {
		props[p.name] = map[string]any{"type": p.jsonType(), "description": p.desc}
		req = append(req, p.name)
	}
	for _, p := range t.optional {
		props[p.name] = map[string]any{"type": p.jsonType(), "description": p.desc}
	}
	for _, p := range t.boolArgs {
		props[p.name] = map[string]any{"type": "boolean", "description": p.desc}
	}
	s := map[string]any{"type": "object", "properties": props}
	if len(req) > 0 {
		s["required"] = req
	}
	return s
}

// ParamDoc describes one argument of a tool.
type ParamDoc struct {
	Name, Type, Desc string
	Required         bool
}

// ToolDoc describes a tool for the developer docs: generated from the
// definitions below, so it can't drift. Action is the token action it needs
// ("read" for reading tools).
type ToolDoc struct {
	Name, Desc, Action string
	Also               string // a second action a token needs ("" = none)
	Params             []ParamDoc
}

// Catalog lists the tools in the order tools/list returns them, as the
// standard workflow words them.
func Catalog() []ToolDoc { return CatalogFor(workflow.Flow{}) }

// CatalogFor lists the tools as tools/list returns them in workflow f.
func CatalogFor(f workflow.Flow) []ToolDoc {
	var out []ToolDoc
	for _, t := range tools {
		t = t.in(f)
		d := ToolDoc{Name: t.name, Desc: t.desc, Action: actionOf(t, args{}), Also: t.also}
		for _, p := range t.required {
			d.Params = append(d.Params, ParamDoc{p.name, p.jsonType(), p.desc, true})
		}
		for _, p := range t.optional {
			d.Params = append(d.Params, ParamDoc{p.name, p.jsonType(), p.desc, false})
		}
		for _, p := range t.boolArgs {
			d.Params = append(d.Params, ParamDoc{p.name, "boolean", p.desc, false})
		}
		out = append(out, d)
	}
	return out
}

// ProtocolVersions are the MCP versions the server speaks, newest first.
func ProtocolVersions() []string { return slices.Clone(protocols) }

var (
	pEng     = param{"engagement", "engagement ID, e.g. 2026-11-acme-webapp"}
	pFinding = param{"finding", "finding ID (F-001) or directory name (F-001-sql-injection)"}
	pKey     = param{"idempotency_key", "a name of your own for this call (1 to 128 printable ASCII characters, no spaces): a retry with the same key and arguments gets the first answer and writes nothing more; kept per token for 24 hours"}
)
