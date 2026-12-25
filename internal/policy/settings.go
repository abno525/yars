package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// checkRules runs the check rules on each finding old..new changes, as new
// has it, and returns the refusals: errors of a finding in verification or
// later (the website gates Submit and Approve on them, Complete in the
// simple workflow, so they can't be pushed in past that), not counting the
// ones dismissed on the finding. Warnings, and errors of drafts, go to
// Notes.
func (c *Checker) checkRules(old, new string) []string {
	if c.Linter == nil || c.Eng == "" {
		return nil
	}
	held := "Submit" // what a draft's error holds back
	if workflow.FlowOf(c.Cfg).Simple {
		held = "Complete"
	}
	changes, err := c.Repo.ChangedFiles(old, new)
	if err != nil {
		return []string{"server: " + err.Error()}
	}
	short := shortHash(new)
	var ps []string
	for _, ch := range changes {
		seg := strings.Split(ch.Path, "/")
		if ch.Status == 'D' || len(seg) != 3 || seg[0] != "findings" || seg[2] != "finding.md" {
			continue
		}
		nb, err := c.Repo.Show(new, ch.Path)
		if err != nil {
			continue
		}
		f, err := finding.Parse(nb)
		if err != nil {
			continue // refused as unparseable already
		}
		status := "draft"
		if ob, err := c.Repo.Show(old, ch.Path); err == nil && old != "" {
			status = c.status(c.Eng, f.Meta.ID, ob)
		}
		f.Meta.Status = status
		f.Meta.Engagement = c.Eng // the engagement's own rules
		if status == unreadable {
			f.Meta.Status = "complete" // rules see a known status: the strictest
		}
		var dismissed map[string]db.Dismissal
		if c.DB != nil {
			if dismissed, err = c.DB.Dismissals(c.Eng, f.Meta.ID); err != nil {
				return []string{"server: " + err.Error()}
			}
		}
		blocks := status == "verification" || status == "complete" || status == "reported" || status == unreadable
		for _, v := range c.Linter.Lint(context.Background(), f, rules.All) {
			// as the website: its own dismissal, or one made before they
			// were per row, while it covers the matches the row has
			if _, ok := db.Covering(dismissed, v.Rule, v.Target, v.Quote, v.Matches()); ok {
				continue
			}
			level := v.Level
			if v.Target == "rules" || v.Target == "ai" {
				level = "could not run" // a broken rule or a missing AI provider
			} else if level == "error" && !blocks {
				level = "error; blocks " + held
			}
			line := "commit " + short + " " + ch.Path + ": check " + v.Rule + " (" + level + "): " + v.Message
			if q := strings.Join(strings.Fields(v.Quote), " "); q != "" {
				line += fmt.Sprintf(" (%q)", q)
			}
			switch {
			case level == "error":
				ps = append(ps, line)
			case !slices.Contains(c.Notes, line): // a rule may report per section
				c.Notes = append(c.Notes, line)
			}
		}
	}
	return ps
}

// cfgAt is the server's config with the structure (sections, details
// rows, severities, report sections, appendices, CVSS) as rev's config.yaml has it;
// the server's own when rev has none or it does not load (that file's
// problem is reported on its own).
func (c *Checker) cfgAt(rev string) config.Config {
	out := c.Cfg
	if b, ok := c.show(rev, ".yars/config.yaml"); ok {
		if l, err := store.CheckConfig(b); err == nil {
			out.Sections, out.DetailsRows, out.Severities, out.ReportSections, out.Appendices, out.CVSS = l.Sections, l.DetailsRows, l.Severities, l.ReportSections, l.Appendices, l.CVSS
		}
	}
	return out
}

// workflowChange is why config.yaml as b may not land ("" when it may): the
// workflow is set by yars init and cannot change, so b names the one the
// server runs, Cfg's (the hook takes it from the database, whatever the
// server's config.yaml says: broken, or changed by a hand edit), not the one
// the commit's parent names. A b whose key cannot be read is refused as a
// config that does not load.
func (c *Checker) workflowChange(b []byte) string {
	was := workflow.FlowOf(c.Cfg)
	if now, ok := workflowKey(b); !ok || now == was {
		return ""
	}
	return fmt.Sprintf("workflow is set by yars init (this server runs the %s workflow) and cannot change", was.Name())
}

// workflowKey is the workflow config.yaml as b sets up, read through its
// workflow key alone; ok is false when b is not YAML that key reads from.
func workflowKey(b []byte) (workflow.Flow, bool) {
	var k struct {
		Workflow string `yaml:"workflow"`
	}
	if err := yaml.Unmarshal(b, &k); err != nil {
		return workflow.Flow{}, false
	}
	return workflow.FlowOf(config.Config{Workflow: k.Workflow}), true
}

// droppedInUse refuses a config.yaml (as now) that drops a section,
// severity or details row name that findings of any engagement, or the
// templates as new has them, still use, against the file as old has it
// (the server's config without one). Only ids and template files are
// named: titles are the findings' own text. Those of engagements that u does
// not see are counted.
func (c *Checker) droppedInUse(u config.User, old, new string, now config.Config) []string {
	was := c.Cfg
	if ob, ok := c.show(old, ".yars/config.yaml"); ok {
		if oc, err := config.Parse(ob); err == nil {
			was = oc
		}
	}
	tpls := map[string]*finding.Finding{}
	names, _ := c.Repo.ListTree(new, ".yars/templates")
	for _, n := range names {
		if !strings.HasSuffix(n, ".md") {
			continue
		}
		if b, ok := c.show(new, ".yars/templates/"+n); ok {
			if f, err := finding.Parse(b); err == nil {
				tpls["template "+n] = f
			}
		}
	}
	st := store.New(c.Repo, c.Cfg, c.DB)
	sees, err := st.SeenBy(u)
	if err != nil {
		return []string{"server: " + err.Error()}
	}
	uses, err := st.DroppedInUse(was, now, tpls)
	var at *store.PlaceError
	if errors.As(err, &at) && !sees(at.Eng) {
		return []string{"server: the findings of another engagement cannot be read"}
	}
	if err != nil {
		return []string{"server: " + err.Error()}
	}
	var ps []string
	for _, use := range uses {
		ps = append(ps, use.SeenBy(sees).String())
	}
	return ps
}

// ruleSet loads the main repo's rule files as rev has them (none for "").
func (c *Checker) ruleSet(rev string) *rules.Set {
	files := map[string][]byte{}
	if rev != "" {
		names, _ := c.Repo.ListTree(rev, ".yars/rules")
		for _, n := range names {
			if b, err := c.Repo.Show(rev, ".yars/rules/"+n); err == nil {
				files[n] = b
			}
		}
	}
	return rules.LoadFiles(".yars/rules", files)
}

// exporterProblems checks a pushed exporter file as the export setup
// saves one: its id, its settings, and an admin for what export.NeedsAdmin
// keeps to one (a service's address, key variables and target).
func (c *Checker) exporterProblems(u config.User, old, new, p, file string) []string {
	if !export.IDRe.MatchString(strings.TrimSuffix(file, ".yaml")) {
		return []string{"exporter ids are lowercase letters, digits, - and _ (the file is <id>.yaml)"}
	}
	b, _ := c.show(new, p)
	ex, err := export.Parse(file, b)
	if err != nil {
		return []string{err.Error()}
	}
	var prev *export.Exporter
	if ob, ok := c.show(old, p); ok {
		if pe, err := export.Parse(file, ob); err == nil {
			prev = &pe
		}
	}
	if export.NeedsAdmin(prev, ex) && !u.IsAdmin {
		// where a service sends the keys and the findings
		return []string{export.AdminOnly}
	}
	return nil
}

// brandProblems checks a pushed file under .yars/brands as Export › Brands
// saves it, and the deletion of one that engagements name.
func (c *Checker) brandProblems(new, file string, status byte) []string {
	id, isBrand := strings.CutSuffix(file, ".yaml")
	isLogo := false
	if !isBrand {
		id, isLogo = strings.CutSuffix(file, ".png")
	}
	body := func(name string) ([]byte, bool) { return c.show(new, ".yars/brands/"+name) }
	var ps []string
	switch {
	case status == 'D':
		if !isBrand || !export.IDRe.MatchString(id) {
			return nil // a logo alone, or a file the server does not read
		}
		used, err := store.New(c.Repo, c.Cfg, c.DB).BrandUse(id)
		if err != nil {
			ps = append(ps, store.Refusal(err))
		} else if len(used) > 0 {
			ps = append(ps, "brand "+id+" is still used by: "+store.FirstUses(used))
		}
		if _, ok := body(id + ".png"); ok {
			ps = append(ps, "delete "+id+".png too")
		}
	case isBrand && !strings.Contains(id, "/"):
		b, _ := body(file)
		brand, err := export.ParseBrand(file, b)
		if err != nil {
			ps = append(ps, err.Error())
		} else if l := brand.Language; l != "" {
			// of this commit, not of the server's folder: what lies there may be
			// in no commit
			if _, ok := c.show(new, ".yars/languages/"+l+".yaml"); !ok {
				ps = append(ps, "language: there is no .yars/languages/"+l+".yaml")
			}
		}
	case isLogo && export.IDRe.MatchString(id):
		b, _ := body(file)
		if err := export.CheckLogo(b); err != nil {
			ps = append(ps, err.Error())
		}
		if _, ok := body(id + ".yaml"); !ok {
			ps = append(ps, "there is no "+id+".yaml")
		}
	default:
		ps = append(ps, "brands are <id>.yaml and <id>.png")
	}
	return ps
}

// languageProblems checks a pushed file under .yars/languages as the server
// reads it, and the deletion of one that a brand of the same commit is in.
func (c *Checker) languageProblems(new, file string, status byte) []string {
	code, ok := strings.CutSuffix(file, ".yaml")
	switch {
	case status == 'D':
		if used := c.brandsIn(new, code); ok && len(used) > 0 {
			return []string{"language " + code + " is still used by: " + store.FirstUses(used)}
		}
		return nil
	case !ok || strings.Contains(code, "/"):
		return []string{"languages are <code>.yaml"}
	}
	b, _ := c.show(new, ".yars/languages/"+file)
	if _, err := export.ParseLanguage(file, b); err != nil {
		return []string{err.Error()}
	}
	return nil
}

// brandsIn are the IDs of the brands of the commit rev that are in the
// language code.
func (c *Checker) brandsIn(rev, code string) []string {
	var out []string
	names, _ := c.Repo.ListTree(rev, ".yars/brands")
	for _, n := range names {
		if !strings.HasSuffix(n, ".yaml") {
			continue
		}
		b, _ := c.show(rev, ".yars/brands/"+n)
		if brand, err := export.ParseBrand(n, b); err == nil && brand.Language == code {
			out = append(out, brand.ID)
		}
	}
	return out
}
