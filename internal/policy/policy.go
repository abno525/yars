// Package policy decides whether a git push may update the data repo. A
// push carries content only: workflow state and chat live in the YARS
// database, so the rules here are about paths, authorship and whether the
// finding may still be edited.
package policy

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/history"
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
// and the server has deleted since. The main repository holds the settings,
// which no single action stands for: a change there takes every action.
func (c *Checker) tokenProblem(old, parent string, ch gitrepo.Change) string {
	if c.Token == nil {
		return ""
	}
	if c.Eng == "" {
		if c.Token.Full(workflow.FlowOf(c.Cfg).Simple) {
			return ""
		}
		return "this token cannot change the settings; use one with every action"
	}
	scopes := []string{"edit"}
	if seg := strings.Split(ch.Path, "/"); len(seg) >= 3 && seg[0] == "findings" {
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
