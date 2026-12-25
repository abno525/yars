package policy

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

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
	ps = append(ps, c.nameProblems(store.CoAuthorList, u, eng, n, credits)...)
	ps = append(ps, c.nameProblems(store.FinderList, u, eng, n, credits)...)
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

// nameProblems is what is wrong with who changed the list l, and with whom
// that of n names that the server's version was does not (nil: a new finding).
// All of it a later commit can put right: the server reads the result only.
// The form of the list is store.FindingProblems' matter. Without a database
// (yars lint in a clone) no account and no team is asked.
func (c *Checker) nameProblems(l store.NameList, u config.User, eng string, n finding.Meta, was *finding.Meta) []problem {
	var had, reviewers []string
	if was != nil {
		had = l.Of(*was)
	}
	if store.SameNames(l.Of(n), had) {
		return nil
	}
	if ps := namesLocked(u, l.Key, was); ps != nil {
		return ps
	}
	if c.DB == nil || l.Check(n.Author, l.Of(n)) != nil {
		return nil // no name of a list that is too long is looked up
	}
	if was != nil && l.Rights {
		st, err := c.DB.State(eng, was.ID)
		if err != nil {
			return fixable("the workflow state of " + was.ID + again)
		}
		for _, r := range st.Reviewers {
			reviewers = append(reviewers, r.Name)
		}
	}
	sees := func(x config.User) (bool, error) {
		if all, err := store.SeesAllIn(c.DB, x); err != nil || all {
			return all, err
		}
		return c.DB.IsMember(eng, x.Username)
	}
	var ps []problem
	for _, name := range l.Of(n) {
		if slices.Contains(had, name) {
			continue
		}
		x, found := c.user(name)
		why, err := l.Refusal(name, x, found, reviewers, sees)
		if err != nil {
			return fixable("the team" + again)
		}
		if why != "" {
			ps = append(ps, fixable(l.Key+": "+why)...)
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
