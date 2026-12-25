package policy

import (
	"errors"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

// file checks one changed path.
func (c *Checker) file(u config.User, old, new string, ch gitrepo.Change) []problem {
	p := ch.Path
	seg := strings.Split(p, "/")
	if ch.Status != 'D' && ch.Mode != "100644" && ch.Mode != "100755" {
		return lasting("only regular files are allowed (no symlinks or submodules)")
	}
	for i, s := range seg {
		if strings.HasPrefix(strings.ToLower(s), ".git") && !(i == 0 && (p == ".gitattributes" || p == ".gitignore")) {
			return lasting("git control files are not allowed here")
		}
	}
	if why := serverOnly(p); why != "" {
		return lasting(why)
	}
	switch {
	case seg[0] == ".yars":
		// what the website keeps to admins (Admin › Structure, AI and Rules) is
		// an admin's here too, whatever the role; the rest is a director's.
		// The name is compared in any case: a checkout on a case-insensitive
		// file system takes .yars/Rules for .yars/rules; a plain name folds as
		// ToLower does, and one that is not plain may be either
		name := ""
		if len(seg) > 1 {
			name = strings.ToLower(seg[1])
		}
		admins := name == "config.yaml" || name == "rules" || len(seg) > 1 && !plainName(seg[1])
		if !admins && !manager(u) {
			return lasting("only a director can change .yars (exporters, templates)")
		}
		// a deletion puts nothing on a checkout to mistake: a name the older
		// rules let in can always go (or be moved to the server's spelling)
		add := ch.Status != 'D'
		if len(seg) == 1 {
			if add {
				return lasting(".yars must be a folder")
			}
			return nil
		}
		plain := plainName(seg[1]) && (len(seg) != 3 || yarsExts[name] == nil || plainName(seg[2]))
		if add && !plain {
			return lasting(".yars names are plain ASCII, without ~ (a case-insensitive checkout may take another name for one the server reads)")
		}
		if add && name == "config.yaml" && len(seg) > 2 {
			return lasting(".yars/config.yaml must be a file")
		}
		if admins && !u.IsAdmin {
			// at any depth: a rule may run a script kept in a subfolder. A
			// deletion of a name that is not plain may remove either from a
			// checkout.
			return lasting("only an admin can change .yars/config.yaml and .yars/rules (on the website: Admin › Structure, AI and Rules)")
		}
		if add && name != seg[1] && slices.Contains(yarsNames, name) {
			// the server reads one spelling; another would skip its checks
			return lasting("spell it .yars/" + name + ": a name that differs only in case clashes with it on a case-insensitive checkout")
		}
		if add && len(seg) == 3 {
			for _, x := range yarsExts[name] {
				if strings.HasSuffix(strings.ToLower(seg[2]), x) && !strings.HasSuffix(seg[2], x) {
					return lasting("spell it " + x + ": an extension that differs only in case clashes with it on a case-insensitive checkout")
				}
			}
		}
		if p == ".yars/config.yaml" {
			if ch.Status == 'D' {
				return lasting("cannot be deleted (every setting would fall back to its default); push the settings you want instead")
			}
			// the server applies it as soon as the push lands
			b, _ := c.show(new, p)
			var ps []problem
			if w := c.workflowChange(b); w != "" {
				ps = lasting(w)
			}
			now, err := store.CheckConfig(b)
			if err != nil {
				return append(ps, lasting(err.Error())...)
			}
			return append(ps, lasting(c.droppedInUse(u, old, new, now)...)...)
		}
		if len(seg) == 3 && seg[1] == "rules" && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			// as Admin › Rules: no load problem the folder did not have
			ps := rules.NewProblems(c.ruleSet(old), c.ruleSet(new))
			var out []problem
			for _, pr := range ps {
				if strings.Contains(pr.Message, "("+seg[2]+")") {
					out = append(out, lasting(pr.Message)...)
				}
			}
			return out
		}
		if len(seg) == 3 && seg[1] == "exporters" && strings.HasSuffix(p, ".yaml") && ch.Status != 'D' {
			return lasting(c.exporterProblems(u, old, new, p, seg[2])...)
		}
		if len(seg) == 3 && seg[1] == "templates" && strings.HasSuffix(p, ".md") && ch.Status != 'D' {
			// findings made from a template take its content as it is
			b, _ := c.show(new, p)
			f, err := finding.Parse(b)
			if err != nil {
				return lasting("cannot parse: " + err.Error())
			}
			var of *finding.Finding
			if ob, ok := c.show(old, p); ok {
				of, _ = finding.Parse(ob)
			}
			// against the names its own commit configures
			return lasting(store.TemplateProblems(c.cfgAt(new), f, of)...)
		}
		if seg[1] == "brands" {
			return lasting(c.brandProblems(new, strings.Join(seg[2:], "/"), ch.Status)...)
		}
		if seg[1] == "languages" {
			return lasting(c.languageProblems(new, strings.Join(seg[2:], "/"), ch.Status)...)
		}
		return nil
	case p == ".gitattributes":
		if !manager(u) {
			return lasting("only a director can change .gitattributes")
		}
		// eol or working-tree-encoding on .yars/rules or config.yaml would
		// change what an admin wrote as it is checked out
		if !u.IsAdmin {
			return lasting("only an admin can change .gitattributes (it sets how files are checked out, .yars/rules and config.yaml too)")
		}
		return nil
	case p == "README.md" || p == "engagements/.gitkeep" || p == ".gitignore":
		// these land in every colleague's clone, where their tools and agents
		// read them: a director's to change, add or delete
		if !manager(u) {
			return lasting("only a director can change " + p)
		}
		return nil
	case len(seg) < 3 || seg[0] != "engagements" || !store.ValidID(seg[1]):
		return lasting(c.outside())
	case len(seg) == 3 && seg[2] == "engagement.yaml":
		if !manager(u) {
			return lasting("only a director can create an engagement, only a director or a lead can change one")
		}
		if ch.Status == 'D' {
			return lasting("engagement.yaml cannot be deleted (a director archives an engagement in YARS)")
		}
		b, _ := c.show(new, p)
		e, err := store.ParseEngagement(b)
		if err != nil {
			return fixable("cannot parse: " + err.Error())
		}
		// as the engagement's Settings tab saves it; type and source stay
		var prev *store.Engagement
		if ob, ok := c.show(old, p); ok {
			if pe, err := store.ParseEngagement(ob); err == nil {
				prev = &pe
			}
		}
		ps := store.EngagementProblems(prev, e)
		// a brand that is set has to be there; one that is no id is refused
		// already
		if c.Brand != nil && export.IDRe.MatchString(e.Brand) && (prev == nil || e.Brand != prev.Brand) {
			if err := c.Brand(e.Brand); err != nil {
				ps = append(ps, err.Error())
			}
		}
		if p := store.RiskProblem(c.Cfg, prev, e); p != "" {
			ps = append(ps, p)
		}
		return fixable(ps...)
	}
	// everything else lives inside an existing engagement and finding. Nothing
	// below is asked without one, so it counts in every commit: a side branch
	// with no engagement.yaml could bring any file
	if _, ok := c.show(new, "engagements/"+seg[1]+"/engagement.yaml"); !ok && ch.Status != 'D' {
		return lasting("engagement " + seg[1] + " does not exist (a director creates engagements)")
	}
	// report-level sections: Markdown bodies the team writes
	if slug, ok := strings.CutSuffix(seg[len(seg)-1], ".md"); len(seg) == 4 && seg[2] == "report" && ok && store.ValidID(slug) {
		if ch.Status == 'D' {
			return nil
		}
		if b, ok := c.show(new, p); ok {
			if err := finding.ValidateBody(string(b)); err != nil {
				return fixable(err.Error())
			}
		}
		return nil
	}
	// the sections' pictures, the team's too
	if len(seg) >= 5 && seg[2] == "report" && seg[3] == "attachments" {
		if ch.Status == 'D' {
			return nil
		}
		b, _ := c.show(new, p)
		if err := store.CheckReportAttachment(strings.Join(seg[4:], "/"), b, ch.Mode == "100755"); err != nil {
			return lasting(store.Refusal(err))
		}
		return nil
	}
	// the scope lists, the team's too
	if len(seg) == 4 && seg[2] == "report" && seg[3] == "scope.yaml" {
		if ch.Status == 'D' {
			return nil
		}
		b, _ := c.show(new, p)
		never, rest := store.ScopeProblems(b)
		return append(lasting(never...), fixable(rest...)...)
	}
	// which tests were done, the team's too
	if len(seg) == 4 && seg[2] == "report" && seg[3] == "coverage.yaml" {
		if ch.Status == 'D' {
			return nil
		}
		prev, _ := c.show(old, p)
		b, _ := c.show(new, p)
		never, rest := store.CoverageProblems(prev, b)
		return append(lasting(never...), fixable(rest...)...)
	}
	// the order of the findings, the team's too
	if len(seg) == 4 && seg[2] == "report" && seg[3] == "order.yaml" {
		if ch.Status == 'D' {
			return nil
		}
		dirs, err := c.listTree(new, "engagements/"+seg[1]+"/findings")
		if err != nil {
			return lasting("server: " + err.Error())
		}
		prev, _ := c.show(old, p)
		next, _ := c.show(new, p)
		return fixable(store.OrderProblems(prev, next, func(id string) bool {
			// a folder is <ID> or <ID>-<slug>; its whole name is no ID
			if short := store.LogID(id); strings.HasPrefix(id, short+"-") {
				return false
			}
			return slices.ContainsFunc(dirs, func(d string) bool { return d == id || strings.HasPrefix(d, id+"-") })
		})...)
	}
	if len(seg) >= 5 && seg[2] == "findings" && store.ValidID(seg[3]) {
		fp := strings.Join(seg[:4], "/") + "/finding.md"
		switch {
		case len(seg) == 5 && seg[4] == "finding.md":
			return c.findingFile(u, old, new, ch, seg[1], seg[3])
		case len(seg) == 5 && seg[4] == "chat.jsonl":
			if ch.Status == 'D' {
				return nil // removing a leftover from before the database
			}
			return lasting("chat lives in YARS now (web UI or /mcp), not in git")
		case len(seg) >= 6 && seg[4] == "attachments":
			// locked with the finding's text
			if p := c.attachmentLock(u, old, seg[1], seg[3]); p != "" {
				return lasting(p)
			}
			if ch.Status == 'D' {
				return nil
			}
			var ps []problem
			if _, ok := c.show(new, fp); !ok {
				ps = fixable("attachment for a finding that does not exist")
			}
			// as the website accepts uploads; asked also without a finding:
			// history keeps the bytes
			b, _ := c.show(new, p)
			if err := store.CheckAttachment(strings.Join(seg[5:], "/"), b, ch.Mode == "100755", c.Evidence); err != nil {
				var pe *store.PointerError
				ps = append(ps, problem{store.Refusal(err), errors.As(err, &pe)})
			}
			return ps
		}
		// already inside a finding: only its attachments folder is open
		return lasting("not allowed here; a finding's files go in findings/<finding>/attachments/")
	}
	return lasting(c.outside())
}
