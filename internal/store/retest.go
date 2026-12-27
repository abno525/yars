package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// CreateRetest creates engagement e (type retest) from source, copying the
// findings in dirs as fresh drafts with a retest link. The source engagement
// is never modified. One commit; only directors, and no lead of source. The
// retest holds its own name for the bytes of evidence (linkEvidence).
//
// assignee becomes the author of every copy (the retester); "" keeps each
// finding's original author.
func (s *Store) CreateRetest(e Engagement, source string, dirs []string, assignee string, u config.User) error {
	return s.CreateRetestWith(e, source, dirs, assignee, RetestCopy{}, u)
}

// RetestCopy is what a retest takes from its source beside the findings.
type RetestCopy struct {
	Targets  bool // report/scope.yaml, both lists
	Contacts bool
}

// CreateRetestWith is CreateRetest with a copy of what with names. Targets that
// do not load are refused (ErrScopeFile).
func (s *Store) CreateRetestWith(e Engagement, source string, dirs []string, assignee string, with RetestCopy, u config.User) error {
	dirs = slices.Compact(slices.Sorted(slices.Values(dirs)))
	u.EngRole = "" // it makes an engagement: a lead of the source may not
	refusal := &workflow.Denied{Reason: "only a director can start a retest"}
	if !workflow.AtLeast(u, "director") {
		return refusal
	}
	if err := checkNewID(e.ID); err != nil {
		return err
	}
	if strings.TrimSpace(e.Name) == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidValue)
	}
	if len(dirs) == 0 {
		return fmt.Errorf("%w: select at least one finding", ErrInvalidValue)
	}
	src, err := s.Engagement(source)
	if err != nil {
		return err
	}
	if s.rootErr != nil {
		return s.rootErr
	}
	if s.db == nil { // the links to the originals and the team live there
		return ErrNoDB
	}
	// the retest's own values, as its Settings tab would take them
	e.Type, e.Source = "retest", source
	// the same client's text: a source that takes no AI makes a retest that
	// takes none
	if src.AIOff() {
		e.AI = "off"
	}
	if err := CheckEngagement(nil, e); err != nil {
		return err
	}
	// the same firm's report: the source's brand as it is, also one the check
	// would refuse (a file from before there were brands may hold any)
	e.Brand = src.Brand
	// the retester becomes an author and a team member: an account that can
	// sign in, not any string
	if assignee != "" {
		acc, ok, err := s.db.User(assignee)
		switch {
		case err != nil:
			return err
		case !ok:
			return fmt.Errorf("%w: unknown retester %s", ErrInvalidValue, assignee)
		case acc.Disabled:
			return fmt.Errorf("%w: retester %s is disabled", ErrInvalidValue, assignee)
		}
	}
	// the retester is told once the retest is whole and its lock released
	// (this runs after unlock): they are on its team by then. The team it
	// starts with is told as a team made on the website is
	made := false
	var team []string
	defer func() {
		if !made {
			return
		}
		s.Emit(Event{Kind: EventEngCreated, Actor: u.Username, Token: u.Token, Eng: e.ID, Title: e.Name, Type: e.Type, Source: e.Source})
		if len(team) > 0 {
			s.Emit(Event{Kind: EventTeam, Actor: u.Username, Token: u.Token, Eng: e.ID, Added: team})
		}
		if assignee != "" {
			s.Emit(Event{Kind: EventRetest, Actor: u.Username, Token: u.Token, Eng: e.ID, Title: e.Name, Assignee: assignee})
		}
	}()
	unlock := s.lockNew(e.ID)
	defer unlock()
	if err := s.leadsNow(u, "", refusal); err != nil { // "": the account's own role
		return err
	}
	dir := engDir(e.ID)
	if there, err := s.hasFolder(e.ID); err != nil {
		return err
	} else if there {
		return fmt.Errorf("%w: engagement %s already exists", ErrInvalidValue, e.ID)
	}
	if err := s.unused(e.ID); err != nil {
		return err
	}
	if err := s.dropEvidence(e.ID); err != nil {
		return err
	}
	type copyOf struct {
		dir     string
		f       *finding.Finding
		attachs []string // its attachments' names (each read as it is written)
	}
	var copies []copyOf
	seen := map[string]bool{}
	for _, d := range dirs {
		ref, err := s.Finding(source, d)
		if err != nil {
			return fmt.Errorf("%w: finding %s: %v", ErrInvalidValue, d, err)
		}
		// d is the caller's spelling ("1", "001", an ID, a folder); from here
		// on the finding goes by its own folder: one copy of it, in a folder
		// and with a link of that name
		if seen[ref.Dir] {
			continue
		}
		seen[ref.Dir] = true
		d = ref.Dir
		// what was delivered is retested. The status is the one the
		// pages show (a complete finding whose text changed since its
		// approval reads as in verification), read before SetMeta below.
		switch st := ref.F.Meta.Status; {
		case !workflow.Active(st):
			return fmt.Errorf("%w: finding %s is withdrawn", ErrInvalidValue, d)
		case st != "complete" && st != "reported":
			return fmt.Errorf("%w: finding %s is %s; only complete and reported findings are retested", ErrInvalidValue, d, st)
		}
		f := ref.F
		if f.Meta.RetestResult != "" { // the last retest's: this one has its own
			if err := f.SetMeta("retest_result", nil); err != nil {
				return err
			}
		}
		if rows, had := withoutResults(f.Meta.Assets); had {
			if err := f.SetMeta("assets", rows); err != nil {
				return err
			}
		}
		if assignee != "" {
			// without a finder the author is who found it: said, as another is now
			if first := f.Meta.Author; first != assignee && finding.ValidName(first) && len(f.Meta.FoundBy) == 0 {
				if err := setNames(f, "found_by", []string{first}); err != nil {
					return err
				}
			}
			if err := f.SetMeta("author", assignee); err != nil {
				return err
			}
			if err := f.SetMeta("co_authors", nil); err != nil {
				return err
			}
		}
		as, err := s.AttachmentsOf(ref)
		if err != nil {
			return err
		}
		c := copyOf{d, f, nil}
		for _, a := range as {
			if !a.Evidence && a.Size > maxRead { // ReadAttachment would not read it
				return fmt.Errorf("%w: finding %s: attachment %s is larger than %d MB", ErrInvalidValue, d, a.Name, maxRead>>20)
			}
			c.attachs = append(c.attachs, a.Name)
		}
		copies = append(copies, c)
	}
	b, err := yaml.Marshal(e)
	if err != nil {
		return err
	}
	var scope []byte
	if with.Targets {
		if scope, err = s.readFile(scopePath(source)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if _, err := ParseScope(scope); err != nil {
			return err
		}
	}
	// The links and the team first, the repository after, the links taken
	// back if it fails: a retest is whole or not there, never copies that
	// look like plain drafts.
	links := make([][2]string, len(copies)) // each copy's finding ID and folder
	for i, c := range copies {
		links[i] = [2]string{c.f.Meta.ID, c.dir}
	}
	if team, err = s.retestLinks(e.ID, source, assignee, links, with.Contacts, u); err != nil {
		return err
	}
	fail := func(err error) error {
		s.root.RemoveAll(dir)
		s.dropEvidence(e.ID)
		s.db.TxFor(e.ID, func(tx *db.Tx) error { return tx.Purge(e.ID) })
		return err
	}
	// the links took the rows of a deleted engagement with this ID
	if err := s.dropIssued(e.ID); err != nil {
		return fail(err)
	}
	var files []string // relative to the new engagement repo
	write := func(rel string, data []byte) error {
		p := path.Join(dir, rel)
		if err := s.root.MkdirAll(path.Dir(p), 0o700); err != nil {
			return err
		}
		files = append(files, rel)
		return s.writeFile(p, data)
	}
	for _, c := range copies {
		if err := write(path.Join("findings", c.dir, "finding.md"), c.f.Bytes()); err != nil {
			return fail(err)
		}
		for _, name := range c.attachs { // one in memory at a time
			data, err := s.ReadAttachment(source, c.dir, "attachments/"+name)
			if err != nil {
				return fail(err)
			}
			// evidence: its bytes first, as AddFile does. The source's lock is
			// not taken: main's is held, and the order is engagement, then main
			if p, ok, _ := ParsePointer(data); ok {
				if err := s.linkEvidence(source, e.ID, p); err != nil {
					return fail(err)
				}
			}
			if err := write(path.Join("findings", c.dir, "attachments", name), data); err != nil {
				return fail(err)
			}
		}
	}
	if len(scope) > 0 {
		if err := write(path.Join("report", "scope.yaml"), scope); err != nil {
			return fail(err)
		}
	}
	// last: without it the folder is no engagement, so a retest a stop cut off
	// is never taken for a whole one
	if err := write("engagement.yaml", b); err != nil {
		return fail(err)
	}
	msg := fmt.Sprintf("engagement %s: retest of %s (%d findings)", e.ID, source, len(copies))
	if err := s.newEngagementRepo(e.ID, files, msg, u.GitAuthor()); err != nil {
		return fail(err)
	}
	made = true
	return nil
}

// incompleteFile is what HideHalfCopied makes of an engagement.yaml.
const incompleteFile = "engagement.yaml.incomplete"

// HideHalfCopied takes the retest id off every list when a stop cut it off
// before all its findings were copied, and reports whether it did. Its
// engagement.yaml gets another name; nothing is deleted. CreateRetest writes
// that file last, but 1.0 wrote it first, so a retest it left half-copied
// looks whole. The database tells: its rows name every copy, and they come
// before the first file. Only for an engagement folder that has no commit
// yet: later a missing copy is a finding someone deleted.
func (s *Store) HideHalfCopied(id string) (bool, error) {
	e, err := s.Engagement(id)
	if err != nil || e.Type != "retest" || s.db == nil {
		return false, nil // without a file that reads no list shows it
	}
	states, err := s.db.States(id)
	if err != nil {
		return false, err
	}
	for _, st := range states {
		src, dir, _ := strings.Cut(st.RetestSource, "/")
		if src != e.Source || !ValidID(src) || !ValidID(dir) {
			continue
		}
		whole, err := s.copied(src, id, dir)
		if err != nil {
			return false, err
		}
		if !whole {
			return true, s.root.Rename(path.Join(engDir(id), "engagement.yaml"), path.Join(engDir(id), incompleteFile))
		}
	}
	return false, nil
}

// copied reports whether engagement id has the copy of src's finding dir
// with each of its attachments. A power loss can leave a file empty, so the
// sizes count too. For evidence the copy's pointer is the same one, and its
// bytes are there unless they are purged in src as well.
func (s *Store) copied(src, id, dir string) (bool, error) {
	if fi, err := s.root.Stat(findingPath(id, dir)); err != nil || fi.Size() == 0 {
		return false, nil
	}
	as, err := s.attachments(src, dir, "")
	if err != nil {
		return false, err
	}
	cs, err := s.attachments(id, dir, "")
	if err != nil { // as a copy that is not there
		return false, nil
	}
	for _, a := range as {
		i := slices.IndexFunc(cs, func(c Attachment) bool { return c.Name == a.Name })
		if i < 0 || cs[i].SHA256 != a.SHA256 || cs[i].Size != a.Size || cs[i].Purged && !a.Purged {
			return false, nil
		}
	}
	return true, nil
}

// retestsOf lists the retests made from engID and the retests of those,
// nearest first (engagement.yaml's source). The way to a retest goes through
// a deleted one too, which is not listed.
func (s *Store) retestsOf(engID string) ([]Engagement, error) {
	engs, err := s.ListEngagements()
	if err != nil {
		return nil, err
	}
	var gone []db.DeletedEngagement
	if s.db != nil {
		if gone, err = s.db.DeletedEngagements(); err != nil {
			return nil, err
		}
	}
	var out []Engagement
	seen := map[string]bool{engID: true}
	for queue := []string{engID}; len(queue) > 0; queue = queue[1:] {
		for _, e := range engs {
			if e.Type != "retest" || e.Source != queue[0] || seen[e.ID] {
				continue
			}
			seen[e.ID] = true
			queue = append(queue, e.ID)
			out = append(out, e)
		}
		for _, r := range gone {
			if r.Source == queue[0] && !seen[r.Eng] {
				seen[r.Eng] = true
				queue = append(queue, r.Eng)
			}
		}
	}
	return out, nil
}

// copyIn is retest e's copy of finding fid: the finding with that ID whose
// retest link names the engagement e was made from. ok is false when there
// is none (deleted since, say). An error is one that cannot be read (logged).
func (s *Store) copyIn(e Engagement, fid string) (ref FindingRef, ok bool, err error) {
	ref, err = s.Finding(e.ID, fid)
	if errors.Is(err, ErrNotFound) {
		return FindingRef{}, false, nil
	}
	if err != nil {
		s.Log().Error("retest copy not read", "eng", e.ID, "finding", fid, "err", err)
		return FindingRef{}, false, err
	}
	rt := ref.F.Meta.Retest
	return ref, ref.F.Meta.ID == fid && rt != nil && strings.HasPrefix(rt.Source, e.Source+"/"), nil
}

// retestCopies lists the copies of finding fid of engID in the retests
// made from engID and in the retests of those, nearest first (copyIn). A
// retest whose copy is gone is passed over, not its own retests. unread are
// the retests that may have one that cannot be read.
func (s *Store) retestCopies(engID, fid string) (copies []FindingRef, unread []string, err error) {
	rts, err := s.retestsOf(engID)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range rts {
		ref, ok, err := s.copyIn(e, fid)
		if err != nil {
			unread = append(unread, e.ID)
		} else if ok {
			copies = append(copies, ref)
		}
	}
	broken, err := s.brokenRetests(engID, rts, fid)
	return copies, append(unread, broken...), err
}

// brokenRetests are the engagements whose engagement.yaml does not read, so no
// list has them, and whose finding fid the database links to engID or one of
// its retests rts.
func (s *Store) brokenRetests(engID string, rts []Engagement, fid string) ([]string, error) {
	if s.db == nil {
		return nil, nil
	}
	sources := map[string]bool{engID: true}
	for _, e := range rts {
		sources[e.ID] = true
	}
	ids, err := s.EngagementIDs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		if _, err := s.Engagement(id); err == nil || errors.Is(err, ErrNotFound) {
			continue
		}
		st, err := s.db.State(id, fid)
		if err != nil {
			return nil, err
		}
		if src, _, _ := strings.Cut(st.RetestSource, "/"); sources[src] {
			out = append(out, id)
		}
	}
	return out, nil
}

// retestLinks writes a retest's team (the source's with its roles, and the
// retester) and each copy's state (its finding ID and source folder): a fresh
// draft that links to its original; with contacts the source's contacts too, as
// u. It returns the team, each name once.
func (s *Store) retestLinks(id, source, assignee string, copies [][2]string, contacts bool, u config.User) ([]string, error) {
	var team []string
	err := s.db.TxFor(id, func(tx *db.Tx) error {
		if err := tx.Purge(id); err != nil {
			return err
		}
		// the source's team works on the retest, with the retester
		var err error
		if team, err = tx.Members(source); err != nil {
			return err
		}
		if assignee != "" && !slices.Contains(team, assignee) {
			team = append(team, assignee)
		}
		if err := tx.AddMembers(id, team...); err != nil {
			return err
		}
		roles, err := tx.TeamRoles(source)
		if err != nil {
			return err
		}
		for name, role := range roles {
			if _, err := tx.SetMemberRole(id, name, role); err != nil {
				return err
			}
		}
		for _, c := range copies {
			if err := tx.PutState(id, c[0], db.State{Status: "draft", RetestSource: source + "/" + c[1]}); err != nil {
				return err
			}
		}
		if !contacts {
			return nil
		}
		people, err := tx.Contacts(source)
		if err != nil || len(people) == 0 {
			return err
		}
		if err := tx.SetContacts(id, people); err != nil {
			return err
		}
		return tx.Audit(u.Username, "eng.contacts", id, fmt.Sprintf("contacts 0 → %d", len(people)))
	})
	return team, err
}
