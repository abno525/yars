// Package policy decides whether a git push may update the data repo. A
// push carries content only: workflow state and chat live in the YARS
// database, so the rules here are about paths, authorship and whether the
// finding may still be edited.
package policy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// zero reports whether id is git's zero id (no commit): 40 zeros, or 64 in
// a SHA-256 repository.
func zero(id string) bool {
	return (len(id) == 40 || len(id) == 64) && strings.Trim(id, "0") == ""
}

type Update struct{ Old, New, Ref string }

// Checker evaluates pushes against the server's current config, accounts
// and workflow state (never the pushed ones, so a push can't relax its own
// checks).
type Checker struct {
	Repo  *gitrepo.Repo // the repository being pushed to
	Eng   string        // its engagement id; "" = the main repo
	Cfg   config.Config // on the workflow the server runs (see workflowChange)
	Users []config.User
	DB    *db.DB // workflow state (nil: every finding counts as a draft)
	// Token is the pushing token's scopes (nil: a password login, which may
	// do whatever the account may): a new finding needs "create", any other
	// change "edit".
	Token *db.TokenInfo

	// ConfigErr, when set, is why the server's own .yars/config.yaml did not
	// load (Cfg is then the defaults, on the server's workflow): only a push
	// that changes that file is accepted, so an admin can repair it over
	// git.
	ConfigErr error

	// Linter, when set, runs the server's check rules (the Check button's
	// engine) on each finding the push changes, as its last commit has it.
	Linter store.Linter

	// Evidence says whether the server holds the bytes an evidence pointer
	// names, for this engagement (nil: none): git has the pointer only.
	Evidence func(store.Pointer) bool

	// Notes is what the pusher should hear even of an accepted push: rule
	// warnings, and rule errors of drafts.
	Notes []string

	// Brand opens a brand as the server has it now; nil: not checked.
	Brand func(id string) error

	// purged maps the blob ids purged from this engagement's history to
	// their file names, read once per Check: a push from an older
	// clone must not bring one back.
	purged map[string]string
}

// problem is one refusal of a changed file. fixable ones are about what the
// file says: a later commit of the same push can put it right, so they count
// on the push's result only.
type problem struct {
	text    string
	fixable bool
}

// lasting are problems that count in every commit: history would keep the
// file, or the pusher may not touch it.
func lasting(texts ...string) []problem { return problems(false, texts) }

// fixable are problems that a later commit can put right.
func fixable(texts ...string) []problem { return problems(true, texts) }

func problems(fixable bool, texts []string) []problem {
	var ps []problem
	for _, t := range texts {
		ps = append(ps, problem{t, fixable})
	}
	return ps
}

// texts are what the pusher reads of ps.
func texts(ps []problem) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.text)
	}
	return out
}

// lastingTexts are the texts of what no later commit can put right.
func lastingTexts(ps []problem) []string {
	return texts(slices.DeleteFunc(ps, func(p problem) bool { return p.fixable }))
}

// shortHash is a commit as a refusal names it.
func shortHash(hash string) string { return hash[:min(len(hash), 7)] }

// withoutCommit is a refusal without the commit it names ("commit <hash>
// <path>: …", and of a purged file "commit <hash>: <path> …"): the same
// problem of two commits reads the same.
func withoutCommit(p string) string {
	if rest, ok := strings.CutPrefix(p, "commit "); ok {
		if _, rest, ok = strings.Cut(rest, " "); ok {
			return rest
		}
	}
	return p
}

// TokenScopesEnv carries a git token's scopes (comma-separated) from the
// server to the pre-receive hook; unset for a password login.
const TokenScopesEnv = "YARS_TOKEN_SCOPES"

// TokenFromEnv turns the TokenScopesEnv value (set reports whether it was
// present) into the Checker's Token.
func TokenFromEnv(v string, set bool) *db.TokenInfo {
	if !set {
		return nil
	}
	var scopes []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			scopes = append(scopes, s)
		}
	}
	if len(scopes) == 0 {
		scopes = []string{db.ScopeRead} // fail closed
	}
	return &db.TokenInfo{Scopes: scopes}
}

// tokenProblem is why the token may not make a change ("" when it may): a
// change takes "edit", and a file the server does not have (old, its copy) in
// a finding folder without a finding.md there takes "create". Either will do where
// nothing of the server's is touched and nothing is made: a deletion of what
// the server does not have, and a commit on a finding that its parent has
// and the server has deleted since.
func (c *Checker) tokenProblem(old, parent string, ch gitrepo.Change) string {
	if c.Token == nil {
		return ""
	}
	scopes := []string{"edit"}
	if seg := strings.Split(ch.Path, "/"); c.Eng != "" && len(seg) >= 3 && seg[0] == "findings" {
		md := "findings/" + seg[1] + "/finding.md"
		if ch.Status == 'D' {
			if !c.holds(old, md) && !c.holds(old, ch.Path) {
				scopes = []string{"edit", "create"}
			}
		} else if _, ok := c.show(old, md); !ok && !c.holds(old, ch.Path) {
			scopes = []string{"create"}
			if _, ok := c.show(parent, md); ok {
				scopes = []string{"edit", "create"}
			}
		}
	}
	if slices.ContainsFunc(scopes, c.Token.Allows) {
		return ""
	}
	return "this token cannot " + scopes[0] + " findings"
}

func manager(u config.User) bool { return workflow.AtLeast(u, "director") }

func (c *Checker) user(name string) (config.User, bool) {
	for _, x := range c.Users {
		if x.Username == name {
			return x, true
		}
	}
	return config.User{}, false
}

// Check returns the problems with a push by username (empty = accept).
func (c *Checker) Check(username string, ups []Update) []string {
	u, ok := c.user(username)
	if !ok {
		return []string{"unknown user " + username}
	}
	if u.Disabled {
		return []string{"account " + username + " is disabled"}
	}
	// commits are told apart by their author email only: an email two
	// accounts share (set before emails had to be unique) proves nothing
	for _, x := range c.Users {
		if x.Username != u.Username && config.SameEmail(x.GitAuthor().Email, u.GitAuthor().Email) {
			return []string{fmt.Sprintf("the email %s of account %s is also the email of account %s; one of them must change it in Settings › Account before either can push",
				u.GitAuthor().Email, u.Username, x.Username)}
		}
	}
	if c.Eng != "" && c.DB != nil {
		// fail closed: a database error refuses the push
		if m, err := c.DB.EngMeta(c.Eng); err != nil || m.Archived {
			return []string{"engagement " + c.Eng + " is archived (read only)"}
		}
		if all, err := store.SeesAllIn(c.DB, u); err != nil {
			return []string{"server: " + err.Error()}
		} else if !all {
			if member, err := c.DB.IsMember(c.Eng, u.Username); err != nil || !member {
				return []string{"you are not on the team of engagement " + c.Eng}
			}
		}
		// the role u has there; the main repository asks the account's, and a
		// director has none to gain
		if !manager(u) && !workflow.FlowOf(c.Cfg).Simple {
			role, err := c.DB.MemberRole(c.Eng, u.Username)
			if err != nil {
				return []string{"server: " + err.Error()}
			}
			u.EngRole = store.EngRole(role)
		}
	}
	c.purged = nil
	if c.Eng != "" && c.DB != nil {
		p, err := c.DB.PurgedBlobs(c.Eng)
		if err != nil {
			return []string{"server: " + err.Error()}
		}
		c.purged = p
	}
	branch, err := c.Repo.CurrentBranch()
	if err != nil {
		return []string{"server: " + err.Error()}
	}
	if tip := c.Repo.Ref(branch); tip != "" && len(c.purged) > 0 {
		// bytes the server holds again (the same file uploaded on the
		// website after the purge) are no original to keep out
		held, err := c.Repo.TreeBlobs(tip)
		if err != nil {
			return []string{"server: " + err.Error()}
		}
		for id := range held {
			delete(c.purged, id)
		}
	}
	var ps []string
	repairs := false // the push changes .yars/config.yaml (see ConfigErr)
	for _, up := range ups {
		if up.Ref != branch {
			ps = append(ps, up.Ref+": only "+branch+" can be pushed")
			continue
		}
		if zero(up.New) {
			ps = append(ps, up.Ref+": deleting the branch is not allowed")
			continue
		}
		old := up.Old
		if zero(old) {
			old = ""
		}
		// a commit made on the website between the client's read of the
		// refs and its push: refuse before git checks the pushed tree out
		if c.Repo.Ref(up.Ref) != old {
			ps = append(ps, up.Ref+": the server has newer commits; pull, then push again")
			continue
		}
		// every commit is checked on its own for what a later one cannot undo:
		// history keeps each one, and a file the pusher may not change was
		// changed, put back or not. What a file says counts as the push leaves
		// it, so one more commit can put it right
		commits, err := c.Repo.Commits(old, up.New)
		if err != nil {
			ps = append(ps, "server: "+err.Error())
			continue
		}
		pushed := map[string]bool{}
		for _, cm := range commits {
			pushed[cm.Hash] = true
		}
		lastMerge := ""
		touched := map[string]string{} // file → the last commit that changed it
		for _, cm := range commits {
			cps, rep := c.checkCommit(u, cm, old, pushed, touched)
			ps = append(ps, lastingTexts(cps)...)
			repairs = repairs || rep
			if len(cm.Parents) > 1 {
				lastMerge = cm.Hash
			}
		}
		if !onTop(commits, old) {
			// git refuses a forced push after the hook, and says why
			// (receive.denyNonFastForwards). Compared with the server's copy it
			// would seem to take back all that others did since
			continue
		}
		if lastMerge != "" {
			// a merge is checked against a parent the pusher picks: what the
			// push changes up to its last merge is checked against the
			// server's copy too, so no choice of parent hides a deletion or a
			// lock (the commits after it are a line, each checked on its own)
			merge := shortHash(lastMerge)
			wps, rep := c.checkWhole(u, old, lastMerge, func(string) string { return merge }, ps)
			ps = append(ps, lastingTexts(wps)...)
			repairs = repairs || rep
		}
		ps = append(ps, texts(c.checkResult(u, old, up.New, lastMerge, touched, ps))...)
		if len(ps) == 0 {
			// the slow part last: only a push that passed everything else
			ps = append(ps, c.checkRules(old, up.New)...)
		}
	}
	if c.ConfigErr != nil && !repairs {
		ps = append(ps, "the server's .yars/config.yaml cannot be loaded ("+c.ConfigErr.Error()+"); only an admin's push to the main repository that repairs it is accepted")
	}
	return capped(ps)
}

// onTop reports whether a push of commits is on top of old, the server's tip
// ("" for the first push): one of them then has it as a parent.
func onTop(commits []gitrepo.PushedCommit, old string) bool {
	return old == "" || slices.ContainsFunc(commits, func(cm gitrepo.PushedCommit) bool { return slices.Contains(cm.Parents, old) })
}

// maxProblems is how many problems a refusal lists before it sums up the rest.
const maxProblems = 50

func capped(ps []string) []string {
	if len(ps) <= maxProblems {
		return ps
	}
	return append(ps[:maxProblems:maxProblems], fmt.Sprintf("… and %d more problems", len(ps)-maxProblems))
}

// commitChanges lists what commit cm changed against its first parent
// (the empty tree for a root commit). For a merge that is also what the
// other side brought in: it is checked against the first parent's line,
// whatever the other parent is, except the files the merge leaves as the
// server has them now (base, the branch tip before the push; a pull's
// merge of the website's commits) and an archived engagement's workflow.yaml
// (fromArchive). A file of the server's that only another parent has is
// listed too (leftOut). pushed has the hashes of all commits of the push.
func (c *Checker) commitChanges(cm gitrepo.PushedCommit, base string, pushed map[string]bool) (string, []gitrepo.Change, error) {
	if len(cm.Parents) == 0 {
		cs, err := c.Repo.ChangedFiles("", cm.Hash)
		return "", cs, err
	}
	cs, err := c.Repo.ChangedFiles(cm.Parents[0], cm.Hash)
	if err != nil || len(cm.Parents) == 1 || base == "" {
		return cm.Parents[0], cs, err
	}
	fromServer, err := c.Repo.ChangedFiles(base, cm.Hash)
	if err != nil {
		return "", nil, err
	}
	differs := map[string]bool{}
	for _, ch := range fromServer {
		differs[ch.Path] = true
	}
	cs = slices.DeleteFunc(cs, func(ch gitrepo.Change) bool { return !differs[ch.Path] })
	if i := slices.IndexFunc(cs, isStateFile); c.Eng != "" && i >= 0 {
		ok, err := c.fromArchive(cm, pushed)
		if err != nil {
			return "", nil, err
		}
		if ok {
			cs = slices.Delete(cs, i, i+1)
		}
	}
	if c.Eng != "" {
		gone, err := c.leftOut(cm, fromServer, cs)
		if err != nil {
			return "", nil, err
		}
		cs = append(cs, gone...)
	}
	return cm.Parents[0], cs, nil
}

// leftOut lists the files of the server's (fromServer is what differs from
// it) that merge cm leaves out although a commit it merges has them: a
// deletion that cs, against the first parent, does not show when that one is
// from before they were made. A commit on top and a second merge could hide
// it from every other check.
func (c *Checker) leftOut(cm gitrepo.PushedCommit, fromServer, cs []gitrepo.Change) ([]gitrepo.Change, error) {
	listed := map[string]bool{}
	for _, ch := range cs {
		listed[ch.Path] = true
	}
	var missing []gitrepo.Change
	var specs []string // each missing file in each other parent: one git process for all
	for _, ch := range fromServer {
		// (a spec ends at a line break, and no push brings a name with one in)
		if ch.Status != 'D' || listed[ch.Path] || strings.ContainsFunc(ch.Path, unicode.IsControl) {
			continue
		}
		missing = append(missing, ch)
		for _, p := range cm.Parents[1:] {
			specs = append(specs, p+":"+ch.Path)
		}
	}
	objs, err := c.Repo.Objects(specs)
	if err != nil {
		return nil, err
	}
	var out []gitrepo.Change
	n := len(cm.Parents) - 1
	for i, ch := range missing {
		if slices.ContainsFunc(objs[i*n:(i+1)*n], func(o gitrepo.Object) bool { return o.ID != "" }) {
			out = append(out, ch)
		}
	}
	return out, nil
}

func isStateFile(ch gitrepo.Change) bool { return ch.Path == store.StateFileName }

// fromArchive reports whether merge cm leaves workflow.yaml as a commit of
// the server that it merges has it. Archive adds the file and Reopen deletes
// it: the merge of a pull made in between has it, and the server's tip has
// not, so without this a clone could never push again. A parent that is not
// in the push is in the server's history. What the push leaves at its end is
// checked against the tip all the same (checkWhole).
func (c *Checker) fromArchive(cm gitrepo.PushedCommit, pushed map[string]bool) (bool, error) {
	for _, p := range cm.Parents[1:] { // it differs from the first one's
		if pushed[p] {
			continue
		}
		cs, err := c.Repo.ChangedFiles(p, cm.Hash)
		if err != nil {
			return false, err
		}
		if !slices.ContainsFunc(cs, isStateFile) {
			return true, nil
		}
	}
	return false, nil
}

// checkCommit checks one pushed commit as u: its author and each file it
// changed, against the server's copy (base, the branch tip before the push)
// in an engagement, against its parent in the main repo. pushed has the
// push's commits; the files this one changed are noted in touched. It
// reports whether it changes the main repo's config.yaml (see ConfigErr).
func (c *Checker) checkCommit(u config.User, cm gitrepo.PushedCommit, base string, pushed map[string]bool, touched map[string]string) ([]problem, bool) {
	short := shortHash(cm.Hash)
	var ps []problem
	// authored as the pusher (audit trail): by the account's email, which
	// does not change the way names do
	if want := u.GitAuthor(); !config.SameEmail(cm.Author.Email, want.Email) {
		ps = append(ps, lasting(fmt.Sprintf("commit %s: authored by %s <%s>, but the account %s has the email %s; run git config user.email %s, then git commit --amend --reset-author (or rebase older commits)",
			short, cm.Author.Name, cm.Author.Email, u.Username, want.Email, want.Email))...)
	}
	// "AI for <user>" is the server's own Fix with AI commits (History marks
	// them AI): a pushed commit may not take that name
	if _, ai := history.Who(cm.Author.Name); ai {
		ps = append(ps, lasting(fmt.Sprintf("commit %s: the author name %q is kept for Fix with AI; run git config user.name %s, then git commit --amend --reset-author (or rebase older commits)",
			short, cm.Author.Name, u.Username))...)
	}
	// History shows the name, so it may not be a colleague's (with a colleague's
	// email too, the line above has said it)
	if name := strings.TrimSpace(cm.Author.Name); len(ps) == 0 && !strings.EqualFold(name, u.Username) &&
		slices.ContainsFunc(c.Users, func(x config.User) bool { return strings.EqualFold(x.Username, name) }) {
		ps = append(ps, lasting(fmt.Sprintf("commit %s: the author name %q is another account's; run git config user.name %s, then git commit --amend --reset-author (or rebase older commits)",
			short, cm.Author.Name, u.Username))...)
	}
	parent, changes, err := c.commitChanges(cm, base, pushed)
	if err != nil {
		return append(ps, lasting("server: "+err.Error())...), false
	}
	old := parent
	if c.Eng != "" {
		// the lock is the server's: a text of the push itself is not the one
		// that was approved, and would read as one in verification
		old = base
	}
	for _, ch := range changes {
		touched[ch.Path] = short
	}
	cps, repairs := c.checkChanges(u, func(string) string { return short }, old, parent, cm.Hash, changes)
	return append(ps, cps...), repairs
}

// checkWhole checks what old..new changes as a whole against old (the
// server's copy), naming for each file the commit that at gives, and leaves
// out the problems already reported (seen) for the same file.
func (c *Checker) checkWhole(u config.User, old, new string, at func(path string) string, seen []string) ([]problem, bool) {
	changes, err := c.Repo.ChangedFiles(old, new)
	if err != nil {
		return lasting("server: " + err.Error()), false
	}
	known := map[string]bool{}
	for _, p := range seen {
		known[withoutCommit(p)] = true
	}
	ps, repairs := c.checkChanges(u, at, old, old, new, changes)
	ps = slices.DeleteFunc(ps, func(p problem) bool { return known[withoutCommit(p.text)] })
	return ps, repairs
}

// checkResult checks an engagement as the push leaves it (new) against the
// server's copy (old): here counts what a later commit could have put right.
// Each file is named with the last commit that changed it (touched). Anything
// else that no commit was refused for is kept too, to fail closed.
func (c *Checker) checkResult(u config.User, old, new, lastMerge string, touched map[string]string, seen []string) []problem {
	if c.Eng == "" {
		return nil // all of it counted in every commit
	}
	rest := new // no file is expected without a commit that changed it
	if lastMerge != "" {
		rest = lastMerge // a merge can take an older text of the server's
	}
	ps, _ := c.checkWhole(u, old, new, func(path string) string {
		if short, ok := touched[path]; ok {
			return short
		}
		return shortHash(rest)
	}, seen)
	return ps
}

// checkChanges checks the files changes lists (parent..rev) against old,
// naming in each problem the commit that at gives for the file.
func (c *Checker) checkChanges(u config.User, at func(path string) string, old, parent, rev string, changes []gitrepo.Change) ([]problem, bool) {
	var ps []problem
	// sizes first: nothing over the limit is read into memory
	var ids, paths []string
	for _, ch := range changes {
		if ch.Status != 'D' && ch.Mode != "160000" {
			ids, paths = append(ids, ch.Blob), append(paths, ch.Path)
		}
	}
	sizes, err := c.Repo.Sizes(ids)
	if err != nil {
		return lasting("server: " + err.Error()), false
	}
	big := map[string]int64{}
	for i, p := range paths {
		if sizes[i] > store.MaxAttachment {
			big[p] = sizes[i]
		}
	}
	repairs := false
	for _, ch := range changes {
		if c.Eng == "" && ch.Path == ".yars/config.yaml" {
			repairs = true
		}
		short := at(ch.Path)
		var probs []problem
		switch n, tooBig := big[ch.Path]; {
		case strings.ContainsFunc(ch.Path, unicode.IsControl):
			// shown quoted: the name may hold a line break
			ps = append(ps, lasting(fmt.Sprintf("commit %s %q: the file name has control characters (such as a line break); rename it", short, ch.Path))...)
			continue
		case c.purged[ch.Blob] != "" && ch.Status != 'D':
			// an original a director purged, from a clone made before
			ps = append(ps, lasting(fmt.Sprintf("commit %s: %s brings back %s, which was purged from this engagement's history; clone the engagement again and redo your change", short, ch.Path, c.purged[ch.Blob]))...)
			continue
		case tooBig:
			probs = lasting(fmt.Sprintf("%.1f MB; files over 10 MB are not accepted (remove it from the commit: git rm --cached)", float64(n)/(1<<20)))
			if seg := strings.Split(ch.Path, "/"); c.Eng != "" && len(seg) == 4 && seg[0] == "findings" && seg[2] == "attachments" {
				probs[0].text += "; upload it on the website"
			}
		default:
			if p := c.tokenProblem(old, parent, ch); p != "" {
				probs = lasting(p)
				break
			}
			if c.Eng == "" {
				probs = c.mainFile(u, old, rev, ch)
				break
			}
			// rules are written against data-dir paths
			logical := ch
			logical.Path = "engagements/" + c.Eng + "/" + ch.Path
			probs = c.file(u, old, rev, logical)
		}
		for _, p := range probs {
			ps = append(ps, problem{"commit " + short + " " + ch.Path + ": " + p.text, p.fixable})
		}
	}
	return ps, repairs
}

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

// mainFile checks a change in the main repo: settings only; engagement
// pointers and .gitmodules belong to the server.
func (c *Checker) mainFile(u config.User, old, new string, ch gitrepo.Change) []problem {
	// a removed pointer has no mode left: its path tells
	if seg := strings.Split(ch.Path, "/"); ch.Mode == "160000" || ch.Path == ".gitmodules" || (len(seg) == 2 && seg[0] == "engagements" && seg[1] != ".gitkeep") {
		return lasting("engagement pointers are managed by the server; push to the engagement's own repository (/git/e/<id>)")
	}
	if strings.HasPrefix(ch.Path, "engagements/") && ch.Path != "engagements/.gitkeep" {
		return lasting("findings live in the engagement's own repository; push there (/git/e/<id>)")
	}
	return c.file(u, old, new, ch)
}

// real maps a data-dir path to a path in the pushed repository.
func (c *Checker) real(p string) string {
	if c.Eng == "" {
		return p
	}
	return strings.TrimPrefix(p, "engagements/"+c.Eng+"/")
}

func (c *Checker) show(rev, path string) ([]byte, bool) {
	if rev == "" {
		return nil, false
	}
	b, err := c.Repo.Show(rev, c.real(path))
	return b, err == nil
}

func (c *Checker) listTree(rev, dir string) ([]string, error) {
	return c.Repo.ListTree(rev, c.real(dir))
}

// outside is the problem with a path outside the layout, in the pushed
// repository's own terms.
func (c *Checker) outside() string {
	if c.Eng != "" {
		return "not allowed here; findings must live under findings/<finding>/, the pictures of the report sections in report/attachments/"
	}
	return "not allowed here; this repository holds settings (.yars); findings live in each engagement's repository (/git/e/<id>)"
}

// yarsNames are what the server reads in .yars, as it spells them.
var yarsNames = []string{"config.yaml", "rules", "exporters", "templates", "brands", "languages"}

// yarsExts are the extensions the server reads in each .yars folder.
var yarsExts = map[string][]string{"rules": {".yaml", ".yml"}, "exporters": {".yaml"}, "templates": {".md"}, "brands": {".yaml", ".png"}, "languages": {".yaml"}}

// plainName reports whether a name is ASCII without ~, which every
// case-insensitive file system compares as strings.ToLower does: HFS+
// ignores U+200C and its kin, APFS folds ſ to s, NTFS ı to I, and an NTFS
// 8.3 short name (CONFIG~1.YAM) holds a ~.
func plainName(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII || r == '~' })
}

// serverOnly are files that exist only on the server and are never in git.
func serverOnly(p string) bool {
	return p == ".yars/users.yaml" || p == ".yars/tokens.yaml" || p == ".yars/secret.key" || strings.HasPrefix(p, ".yars/yars.db") ||
		p == ".yars/issued" || strings.HasPrefix(p, ".yars/issued/")
}

// evidenceFolder reports whether p is the server's folder of the attachments
// kept outside git, or in it.
func evidenceFolder(p string) bool {
	return p == ".yars/evidence" || strings.HasPrefix(p, ".yars/evidence/")
}

// viewsFolder reports whether p is the server's folder of the clone views
// (store.MainView), or in it.
func viewsFolder(p string) bool {
	return p == ".yars/views" || strings.HasPrefix(p, ".yars/views/")
}

// workFolder reports whether p is the server's folder of the working copies
// of a backup (backup.WorkDir), or in it.
func workFolder(p string) bool {
	return p == ".yars/work" || strings.HasPrefix(p, ".yars/work/")
}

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
	switch {
	case evidenceFolder(strings.ToLower(p)):
		return lasting("evidence files stay on the server; upload them on the website")
	case viewsFolder(strings.ToLower(p)):
		return lasting("clone views stay on the server")
	case workFolder(strings.ToLower(p)):
		return lasting("working copies of a backup stay on the server")
	case serverOnly(strings.ToLower(p)):
		return lasting("accounts, tokens, keys, issued reports and the database stay on the server (yars useradd / yars token), not in git")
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
			return lasting(plain(err))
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
				ps = append(ps, problem{plain(err), errors.As(err, &pe)})
			}
			return ps
		}
		// already inside a finding: only its attachments folder is open
		return lasting("not allowed here; a finding's files go in findings/<finding>/attachments/")
	}
	return lasting(c.outside())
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
			ps = append(ps, plain(err))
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

// plain is a shared rule's error without its "invalid value" prefix.
func plain(err error) string {
	return strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": ")
}

// unreadable is the status of a finding whose workflow state the database
// did not give (a transient error): locked as a complete one is.
const unreadable = "unreadable"

// status is the finding's workflow status for content raw, from the
// database (a complete finding whose content changed after approval counts
// as in verification, as everywhere else; in the simple workflow, which
// reviews nothing, as a draft, and so does a stray verification).
func (c *Checker) status(eng, fid string, raw []byte) string {
	if c.DB == nil {
		return "draft"
	}
	st, err := c.DB.State(eng, fid)
	if err != nil {
		return unreadable // fail closed: only a director may edit, and is told why
	}
	drifted := (st.Status == "complete" || st.Status == "reported") && !store.Approved(st, store.ApprovalHash(raw))
	if workflow.FlowOf(c.Cfg).Simple {
		if drifted || st.Status == "verification" {
			return "draft"
		}
		return st.Status
	}
	if drifted {
		return "verification"
	}
	return st.Status
}

// lockProblem is why u may not change finding o by push (its status from
// the database), "" when u may: one whose move to another engagement is not
// finished is nobody's to change; complete, reported and withdrawn findings
// are a director's; one in verification its assigned reviewers' and
// directors'.
func (c *Checker) lockProblem(u config.User, eng string, o finding.Meta) string {
	if p := c.moveProblem(eng, o.ID); p != "" {
		return p
	}
	switch o.Status {
	case unreadable:
		if !manager(u) {
			return "the workflow state of " + o.ID + " could not be read; push again in a moment"
		}
	case "complete", "reported", workflow.Withdrawn:
		if !manager(u) {
			return o.ID + " is " + o.Status + "; only a director or a lead can change it"
		}
	case "verification":
		if manager(u) {
			return ""
		}
		var revs []string
		if c.DB != nil {
			st, err := c.DB.State(eng, o.ID)
			if err != nil {
				return o.ID + " is in verification; only a director or a lead can change it (its reviewers could not be read)"
			}
			for _, r := range st.Reviewers {
				revs = append(revs, r.Name)
			}
		}
		if slices.Contains(revs, u.Username) {
			return ""
		}
		if len(revs) == 0 {
			return o.ID + " is in verification; only its reviewers, a director or a lead can change it (it has no reviewers)"
		}
		return o.ID + " is in verification; only its reviewers (" + strings.Join(revs, ", ") + "), a director or a lead can change it"
	}
	return ""
}

// moveProblem is why nobody may change finding id of eng while it is being
// moved to another engagement: the end of the move deletes this copy. "" when
// no move of it is open. It names no engagement.
func (c *Checker) moveProblem(eng, id string) string {
	if c.DB == nil || id == "" {
		return ""
	}
	switch moving, err := c.DB.Moving(eng, id); {
	case err != nil:
		return "the workflow state of " + id + " could not be read; push again in a moment"
	case moving:
		return id + " is being moved; it can no longer be changed here"
	}
	return ""
}

// folderID is the ID of the finding in folder dir of eng as it was at old:
// the file's, or the folder's when that does not parse.
func (c *Checker) folderID(old, eng, dir string) string {
	if b, ok := c.show(old, "engagements/"+eng+"/findings/"+dir+"/finding.md"); ok {
		if f, err := finding.Parse(b); err == nil && f.Meta.ID != "" {
			return f.Meta.ID
		}
	}
	return store.LogID(dir)
}

// attachmentLock is why u may not change the attachments of finding
// folder dir of eng as they were at old ("" when u may, or when the finding
// is new).
func (c *Checker) attachmentLock(u config.User, old, eng, dir string) string {
	ob, ok := c.show(old, "engagements/"+eng+"/findings/"+dir+"/finding.md")
	if !ok {
		return ""
	}
	of, err := finding.Parse(ob)
	if err != nil {
		if manager(u) {
			return ""
		}
		return "the finding cannot be parsed; only a director or a lead can change it"
	}
	o := of.Meta
	o.Status = c.status(eng, o.ID, ob)
	return c.lockProblem(u, eng, o)
}

// reusesDeletedID reports whether a new finding takes the id of a finding
// that no longer exists but that the database knows (db.Known), also with its
// number written in another way: F-12 is F-012. A folder renamed within the
// push (the id still existed before) is fine.
func (c *Checker) reusesDeletedID(old, eng, id string) bool {
	if c.DB == nil || id == "" {
		return false
	}
	if c.hadFolder(old, eng, func(o string) bool { return o == id || strings.HasPrefix(o, id+"-") }) {
		return false
	}
	if known, err := c.DB.Known(eng, id); err != nil || known {
		return true
	}
	num := store.NumberOf(id)
	same := func(o string) bool { return store.NumberOf(o) == num }
	if c.hadFolder(old, eng, same) {
		return false
	}
	ids, err := c.DB.KnownIDs(eng)
	return err != nil || slices.ContainsFunc(ids, same)
}

// hadFolder reports whether a finding folder of eng at old, the server's
// copy, is one that same says yes to. A tree that does not read has none.
func (c *Checker) hadFolder(old, eng string, same func(dir string) bool) bool {
	if old == "" {
		return false
	}
	before, err := c.listTree(old, "engagements/"+eng+"/findings")
	return err == nil && slices.ContainsFunc(before, same)
}

// reservedFor is who has the number of the new finding n reserved, when that
// is neither u, who pushes it, nor its author ("" for nobody). Numbers are
// compared, as the next free one is counted, not texts: F-12 is F-012. A
// folder renamed within the push is fine, as in reusesDeletedID.
func (c *Checker) reservedFor(u config.User, old, eng string, n finding.Meta) (string, error) {
	num, ok := store.FolderNum(n.ID)
	if c.DB == nil || !ok {
		return "", nil
	}
	if c.hadFolder(old, eng, func(o string) bool { had, ok := store.FolderNum(o); return ok && had == num }) {
		return "", nil
	}
	reserved, err := c.DB.Reserved(eng)
	if err != nil {
		return "", err
	}
	if who := reserved[num]; who != u.Username && who != n.Author {
		return who, nil
	}
	return "", nil
}

// holds reports whether rev has the file. When git does not say, it has: the
// question is whether a lock is passed by.
func (c *Checker) holds(rev, path string) bool {
	if rev == "" {
		return false
	}
	objs, err := c.Repo.Objects([]string{rev + ":" + c.real(path)})
	return err != nil || objs[0].ID != ""
}

// findingFile checks a finding.md against the server's copy (old). Who may
// change it is asked before what it says: a text that a later commit can put
// right must not hide that the pusher may not touch the file.
func (c *Checker) findingFile(u config.User, old, new string, ch gitrepo.Change, eng, dir string) []problem {
	if ch.Status == 'D' {
		// one made and deleted in the same push was never the server's
		if !c.holds(old, ch.Path) {
			return nil
		}
		// before the right to delete, as for an edit; a renamed folder is a
		// deletion and a new file
		if p := c.moveProblem(eng, c.folderID(old, eng, dir)); p != "" {
			return lasting(p)
		}
		if !manager(u) {
			return lasting("only a director or a lead can delete a finding")
		}
		return nil
	}
	ob, existed := c.show(old, ch.Path)
	var of *finding.Finding
	if existed {
		of, _ = finding.Parse(ob)
	}
	var o finding.Meta // the server's, with its status
	switch {
	case of != nil:
		// also for the server's own text: a merge can hide that a commit before
		// had another one
		o = of.Meta
		o.Status = c.status(eng, o.ID, ob)
		if p := c.lockProblem(u, eng, o); p != "" {
			return lasting(p)
		}
	case existed && !manager(u):
		return lasting("the previous version cannot be parsed; only a director or a lead can repair it")
	}
	nb, _ := c.show(new, ch.Path)
	nf, err := finding.Parse(nb)
	if err != nil {
		return fixable("cannot parse: " + err.Error())
	}
	n := nf.Meta
	// the website's rules, for the parts that differ from the server's copy
	ps := fixable(store.FindingProblems(c.Cfg, nf, of)...)
	// before the return below: an edit that keeps id and author can change them
	credits := c.creditsWere(old, eng, o, of, existed, n.ID)
	ps = append(ps, c.coAuthorProblems(u, eng, n, credits)...)
	ps = append(ps, c.finderProblems(u, n, credits)...)
	ps = append(ps, fixable(templateKeys(nf, of)...)...)
	ps = append(ps, c.resultProblems(eng, o, n)...)
	if !existed {
		if n.Author != u.Username {
			if _, ok := c.user(n.Author); !manager(u) || !ok {
				// in a colleague's name it would be in the history of the finding
				// they make under that number later. Theirs already when the server
				// had it and deleted it since
				was, _ := c.before(new, ch.Path)
				ps = append(ps, problem{"author must be you (" + u.Username + ")", !ok || was.Author == n.Author})
			}
		}
		if n.ID == "" || !(dir == n.ID || strings.HasPrefix(dir, n.ID+"-")) {
			ps = append(ps, fixable(fmt.Sprintf("id %s does not match the directory %s", n.ID, dir))...)
		}
		if others, err := c.listTree(new, "engagements/"+eng+"/findings"); err == nil && n.ID != "" {
			for _, o := range others {
				if o != dir && (o == n.ID || strings.HasPrefix(o, n.ID+"-")) {
					ps = append(ps, fixable("duplicate id "+n.ID+" (also "+o+")")...)
				}
			}
		}
		if c.reusesDeletedID(old, eng, n.ID) {
			ps = append(ps, fixable("id "+n.ID+" belonged to a deleted finding; use a new number")...)
		}
		switch who, err := c.reservedFor(u, old, eng, n); {
		case err != nil:
			ps = append(ps, lasting("server: "+err.Error())...)
		case who != "":
			ps = append(ps, fixable(n.ID+" is reserved by "+who+"; yars new gives a free one")...)
		}
		return ps
	}
	if of == nil {
		return ps
	}
	if n.ID == of.Meta.ID && n.Author == of.Meta.Author {
		return ps
	}
	// a commit that changes one of them counts, put right or not: with a
	// deletion after it the versions before would be another finding's. One
	// that brings the whole file does not: a clone can have made a finding in a
	// folder of the same name as a colleague's
	was, had := c.before(new, ch.Path)
	own := !had || was.ID == n.ID && was.Author == n.Author
	if n.ID != of.Meta.ID {
		ps = append(ps, problem{"id cannot change", own})
	}
	if n.Author != of.Meta.Author {
		ps = append(ps, problem{"author cannot change", own})
	}
	return ps
}

// creditsWere is the server's version, with its status, that a pushed list of
// co-authors or finders is compared with: o when the file was there and parsed
// (of), nil when it did not parse. For a new path it is the finding with the ID
// id in another folder: a director renames a folder like this. nil: a new finding.
func (c *Checker) creditsWere(old, eng string, o finding.Meta, of *finding.Finding, existed bool, id string) *finding.Meta {
	if of != nil {
		return &o
	}
	if existed || old == "" || id == "" {
		return nil
	}
	dirs, _ := c.listTree(old, "engagements/"+eng+"/findings")
	for _, d := range dirs {
		if d != id && !strings.HasPrefix(d, id+"-") {
			continue
		}
		b, _ := c.show(old, "engagements/"+eng+"/findings/"+d+"/finding.md")
		if f, err := finding.Parse(b); err == nil && f.Meta.ID == id {
			f.Meta.Status = c.status(eng, id, b)
			return &f.Meta
		}
	}
	return nil
}

// coAuthorProblems is what is wrong with who changed the co-authors, and with
// whom the list of n names that the server's version was does not (nil: a new
// finding). All of it a later commit can put right: the server reads the
// result only. The form of the list is store.FindingProblems' matter. Without
// a database (yars lint in a clone) no account and no team is asked.
func (c *Checker) coAuthorProblems(u config.User, eng string, n finding.Meta, was *finding.Meta) []problem {
	var had []string
	if was != nil {
		had = was.CoAuthors
	}
	if store.SameNames(n.CoAuthors, had) {
		return nil
	}
	if ps := namesLocked(u, "co_authors", was); ps != nil {
		return ps
	}
	if c.DB == nil || store.CheckCoAuthors(n.Author, n.CoAuthors) != nil {
		return nil // no name of a list that is too long is looked up
	}
	reviewers := map[string]bool{}
	if was != nil {
		st, err := c.DB.State(eng, was.ID)
		if err != nil {
			return fixable("the workflow state of " + was.ID + again)
		}
		for _, r := range st.Reviewers {
			reviewers[r.Name] = true
		}
	}
	var ps []problem
	for _, name := range n.CoAuthors {
		if slices.Contains(had, name) {
			continue
		}
		x, ok := c.user(name)
		ok = ok && !x.Disabled
		if ok {
			all, err := store.SeesAllIn(c.DB, x)
			if err == nil && !all {
				ok, err = c.DB.IsMember(eng, name)
			}
			if err != nil {
				return fixable("the team" + again)
			}
		}
		switch {
		case !ok:
			ps = append(ps, fixable("co_authors: "+name+" is not an enabled account on this engagement's team")...)
		case reviewers[name]:
			ps = append(ps, fixable("co_authors: "+name+" reviews this finding; remove them as a reviewer first")...)
		}
	}
	return ps
}

// again ends the refusal for what the database did not answer.
const again = " could not be read; push again in a moment"

// namesLocked is why u may not change the list under key (co_authors,
// found_by) of the server's version was; nil when they may, or for a new
// finding (nil).
func namesLocked(u config.User, key string, was *finding.Meta) []problem {
	if was == nil {
		return nil
	}
	switch {
	case u.Username != was.Author && !manager(u): // not IsAuthor: a co-author does not choose
		return fixable("only the author, a director or a lead can change " + key)
	case was.Status == unreadable:
		return fixable("the workflow state of " + was.ID + again)
	case was.Status != "draft" && was.Status != "verification":
		return fixable(key + " can only change in draft or verification")
	}
	return nil
}

// finderProblems is coAuthorProblems for found_by. It gives no rights, so a new
// name is any enabled account.
func (c *Checker) finderProblems(u config.User, n finding.Meta, was *finding.Meta) []problem {
	var had []string
	if was != nil {
		had = was.FoundBy
	}
	if store.SameNames(n.FoundBy, had) {
		return nil
	}
	if ps := namesLocked(u, "found_by", was); ps != nil {
		return ps
	}
	if c.DB == nil || store.CheckFinders(n.FoundBy) != nil {
		return nil
	}
	var ps []problem
	for _, name := range n.FoundBy {
		if slices.Contains(had, name) {
			continue
		}
		if x, ok := c.user(name); !ok || x.Disabled {
			ps = append(ps, fixable("found_by: "+name+" is not an enabled account")...)
		}
	}
	return ps
}

// resultProblems is what is wrong with a changed retest_result, or with
// changed assets that have results, besides the values
// (store.FindingProblems): only a retest's copy has them, and a copy that is
// complete or reported keeps the retest_result it has (the assets' may go). o
// is the server's version with its status (the zero value for a new finding),
// n the pushed one. The database knows the copies, by the finding's ID, so a
// renamed folder is one too; without it (yars lint in a clone) nothing is
// refused here.
func (c *Checker) resultProblems(eng string, o, n finding.Meta) []problem {
	set := n.RetestResult != "" && n.RetestResult != o.RetestResult
	gone := n.RetestResult == "" && slices.Contains(workflow.RetestResults, o.RetestResult) && (o.Status == "complete" || o.Status == "reported")
	assets := slices.ContainsFunc(n.Assets, func(a finding.Asset) bool { return a.Result != "" }) && !reflect.DeepEqual(n.Assets, o.Assets)
	if c.DB == nil || !set && !gone && !assets {
		return nil
	}
	st, err := c.DB.State(eng, n.ID)
	if err != nil {
		return lasting("server: " + err.Error())
	}
	isCopy := st.RetestSource != ""
	var ps []problem
	switch {
	case gone && isCopy:
		ps = fixable(o.ID + " is " + o.Status + ": a finding keeps its retest_result; put it back")
	case set && !isCopy:
		ps = fixable("retest_result is only for a finding copied into a retest; remove it")
	}
	if assets && !isCopy {
		ps = append(ps, fixable("an asset's result is only for a finding copied into a retest; remove it")...)
	}
	return ps
}

// before is the front matter that the finding at path had before commit rev,
// in its first parent (nothing in it when that text does not parse), and
// whether it was there.
func (c *Checker) before(rev, path string) (finding.Meta, bool) {
	b, ok := c.show(rev+"^", path)
	if !ok {
		return finding.Meta{}, false
	}
	f, err := finding.Parse(b)
	if err != nil {
		return finding.Meta{}, true
	}
	return f.Meta, true
}
