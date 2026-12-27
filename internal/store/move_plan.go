package store

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// MoveBlock is why ref can't move to another engagement, whichever (nil: it
// can), in words for u: a retest u can't see is not named. A refusal is a
// *workflow.Denied, or ErrArchived. It reads the folder and git, not the
// finding again.
func (s *Store) MoveBlock(ref FindingRef, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	eng, m := ref.EngID, ref.F.Meta
	if err := s.writable(eng); err != nil {
		return err
	}
	no := func(format string, args ...any) error {
		return &workflow.Denied{Reason: fmt.Sprintf(format, args...)}
	}
	if err := movable(m); err != nil {
		return err
	}
	from, err := s.db.MovesTo(eng, m.ID)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(from, func(x db.Move) bool { return !x.Done }) {
		return no("the move that brought %s here is not finished; finish it first", m.ID)
	}
	if m.Retest != nil && m.Retest.Source != "" {
		return no("%s is the copy of a finding in a retest; it stays there", m.ID)
	}
	copies, _, err := s.retestCopies(eng, m.ID)
	if err != nil {
		return err
	}
	if len(copies) > 0 && !s.CanSee(u, copies[0].EngID) {
		return no("%s has a copy in a retest; it stays here", m.ID)
	}
	if len(copies) > 0 {
		return no("%s has a copy in the retest %s; it stays here", m.ID, copies[0].EngID)
	}
	if s.CheckRunning(eng, m.ID) || s.FixRunning(eng, m.ID) {
		return no("a check of %s is running; wait or cancel it", m.ID)
	}
	if err := s.ownFolder(ref); err != nil {
		return err
	}
	as, err := s.AttachmentsOf(ref)
	if err != nil {
		return err
	}
	for _, a := range as {
		if a.HasOriginal {
			return no("%s was redacted; purge its original from the history first", a.Name)
		}
	}
	other, err := s.strayFile(ref, as)
	if err != nil {
		return err
	}
	if other != "" {
		return no("the folder of %s holds %s, which would be lost; remove it first", m.ID, other)
	}
	if p := ref.F.MetaProblem(); p != "" {
		return no("%s", p)
	}
	return nil
}

// movable refuses a finding that is neither a draft nor in verification.
func movable(m finding.Meta) error {
	switch m.Status {
	case "draft", "verification":
		return nil
	case workflow.Withdrawn:
		return &workflow.Denied{Reason: m.ID + " is withdrawn; restore it first"}
	}
	return &workflow.Denied{Reason: m.ID + " is " + m.Status + "; revert it first"}
}

// ownFolder refuses a finding whose ID is not its folder's, or that shares its
// number with another folder: a move finds both by the number.
func (s *Store) ownFolder(ref FindingRef) error {
	id := ref.F.Meta.ID
	if !idOnlyRe.MatchString(id) {
		return &workflow.Denied{Reason: "the finding in " + ref.Dir + " has no number of its own; give it one first"}
	}
	dirs, err := s.FindingDirs(ref.EngID)
	if err != nil {
		return err
	}
	num, _ := idDigits(id)
	for _, d := range dirs {
		if n, ok := idDigits(d); ok && n == num && d != ref.Dir {
			return &workflow.Denied{Reason: "two folders have the number " + id + "; give one of them another first"}
		}
	}
	if !holdsID(ref.Dir, id) {
		return &workflow.Denied{Reason: "the folder of " + id + " is named " + ref.Dir + "; rename it first"}
	}
	return nil
}

// holdsID reports whether a folder of this name is finding id's.
func holdsID(dir, id string) bool { return dir == id || strings.HasPrefix(dir, id+"-") }

// strayFile is the first thing in ref's folder that is neither finding.md nor
// one of its attachments as, relative to the folder ("" when there is none).
func (s *Store) strayFile(ref FindingRef, as []Attachment) (string, error) {
	dir := path.Dir(findingPath(ref.EngID, ref.Dir))
	ents, err := s.readDir(dir)
	if err != nil {
		return "", err
	}
	files := false
	for _, e := range ents {
		switch {
		case e.Name() == "finding.md" && e.Type().IsRegular():
		case e.Name() == "attachments" && e.IsDir():
			files = true
		default:
			return e.Name(), nil
		}
	}
	if !files {
		return "", nil
	}
	if ents, err = s.readDir(attachDir(ref.EngID, ref.Dir)); err != nil {
		return "", err
	}
	for _, e := range ents {
		if !slices.ContainsFunc(as, func(a Attachment) bool { return a.Name == e.Name() }) {
			return "attachments/" + e.Name(), nil
		}
	}
	return "", nil
}

// MoveInto is why ref can't move to engagement to (nil: it can). missing are
// the authors of ref with an enabled account that can't see to. A refusal is a
// *workflow.Denied: only a director reads it, or a lead of both engagements.
func (s *Store) MoveInto(ref FindingRef, to string) (missing []string, err error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	another := &workflow.Denied{Reason: "pick another engagement"}
	if to == ref.EngID || !ValidID(to) {
		return nil, another
	}
	// a deleted ID is no target, also when a hand put its folder back
	if gone, err := s.IDDeleted(to); err != nil {
		return nil, err
	} else if gone {
		return nil, another
	}
	if _, err := s.Engagement(to); err != nil { // none, or one that does not read
		return nil, another
	}
	if err := s.writable(to); errors.Is(err, ErrArchived) {
		return nil, &workflow.Denied{Reason: to + " is archived"}
	} else if err != nil {
		return nil, err
	}
	if s.noAI(ref.EngID) && !s.noAI(to) {
		return nil, &workflow.Denied{Reason: "AI is off in " + ref.EngID + " and on in " + to}
	}
	if err := s.notPurgedIn(ref, to); err != nil {
		return nil, err
	}
	return s.cannotSee(ref, to)
}

// MoveTarget is an engagement that a finding could move to.
type MoveTarget struct {
	ID, Name string
	Missing  []string // as MoveInto's
	AIOff    bool     // no AI there
	Refused  bool     // by MoveInto, for the AI that is off where the finding is
}

// MoveTargets lists the engagements u could move ref to: every one that is not
// archived, but its own; for who is no director the ones they lead. It reads
// each engagement.yaml and team once. An attachment that was purged there is
// left to MoveInto.
func (s *Store) MoveTargets(ref FindingRef, u config.User) ([]MoveTarget, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	rights, err := s.InEach(u)
	if err != nil {
		return nil, err
	}
	engs, err := s.ListEngagements()
	if err != nil {
		return nil, err
	}
	deleted, err := s.db.DeletedIDs()
	if err != nil {
		return nil, err
	}
	authors, err := s.seeingAuthors(ref)
	if err != nil {
		return nil, err
	}
	noAI := s.noAI(ref.EngID)
	var out []MoveTarget
	for _, e := range engs {
		if e.ID == ref.EngID || e.Archived || deleted[e.ID] || !workflow.AtLeast(rights(e.ID), "director") {
			continue
		}
		t := MoveTarget{ID: e.ID, Name: e.Name, AIOff: e.AIOff(), Refused: noAI && !e.AIOff()}
		if t.Missing, err = s.notIn(authors, e.ID); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// maxMovesOn is how many moves MovedTo follows.
const maxMovesOn = 10

// MovedTo is where finding dir (a folder, an ID or a number) of engID is now
// for u. Not ok: it was not moved, is gone, or u may not see where it is; which
// of them is not said. The engagements between do not count.
func (s *Store) MovedTo(u config.User, engID, dir string) (ref FindingRef, ok bool) {
	if s.db == nil {
		return ref, false
	}
	at := db.Move{ToEng: engID, ToFid: dir}
	for range maxMovesOn {
		next, moved, err := s.moveOf(at.ToEng, at.ToFid)
		if err != nil {
			s.Log().Error("where a finding was moved to is not read", "eng", engID, "err", err)
			return ref, false
		}
		if !moved {
			break
		}
		at = next
	}
	if at.FromEng == "" || at.ToEng == "" || !s.CanSee(u, at.ToEng) {
		return ref, false
	}
	ref, err := s.Finding(at.ToEng, at.ToFid)
	return ref, err == nil
}

// moveOf is the finished move of finding dir (a folder, an ID or a number) out
// of eng.
func (s *Store) moveOf(eng, dir string) (db.Move, bool, error) {
	num, ok := idDigits(dir)
	if !ok {
		num, ok = idDigits("F-" + dir)
	}
	if !ok || eng == "" {
		return db.Move{}, false, nil
	}
	l, err := s.db.MovesFrom(eng)
	i := slices.IndexFunc(l, func(m db.Move) bool { n, has := idDigits(m.FromFid); return has && n == num })
	if err != nil || i < 0 {
		return db.Move{}, false, err
	}
	return l[i], true, nil
}

// notPurgedIn refuses an attachment of ref whose content was purged from the
// history of engagement to: the move would bring it back.
func (s *Store) notPurgedIn(ref FindingRef, to string) error {
	purged, err := s.db.PurgedBlobs(to)
	if err != nil || len(purged) == 0 {
		return err
	}
	as, err := s.AttachmentsOf(ref)
	if err != nil {
		return err
	}
	repo, err := s.EngRepo(ref.EngID)
	if err != nil {
		return err
	}
	var specs []string
	for _, a := range as {
		specs = append(specs, "HEAD:"+path.Join("findings", ref.Dir, "attachments", a.Name))
	}
	objs, err := repo.Objects(specs)
	if err != nil {
		return err
	}
	for i, o := range objs {
		if _, was := purged[o.ID]; was && o.ID != "" {
			return &workflow.Denied{Reason: as[i].Name + " was purged from the history of " + to}
		}
	}
	return nil
}

// cannotSee are the authors of ref with an enabled account that see its
// engagement and not engagement to.
func (s *Store) cannotSee(ref FindingRef, to string) ([]string, error) {
	authors, err := s.seeingAuthors(ref)
	if err != nil {
		return nil, err
	}
	return s.notIn(authors, to)
}

// seeingAuthors are the authors of ref with an enabled account that see its
// engagement by its team: who sees every engagement is never missed.
func (s *Store) seeingAuthors(ref FindingRef) ([]string, error) {
	users, err := s.db.Users()
	if err != nil {
		return nil, err
	}
	authors := ref.F.Meta.Authors()
	users = slices.DeleteFunc(users, func(u config.User) bool {
		return u.Disabled || s.SeesAll(u) || !slices.Contains(authors, u.Username)
	})
	var names []string
	for _, u := range users {
		names = append(names, u.Username)
	}
	out, err := s.notIn(names, ref.EngID)
	return slices.DeleteFunc(names, func(n string) bool { return slices.Contains(out, n) }), err
}

// notIn are those of names that are not on the team of eng.
func (s *Store) notIn(names []string, eng string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	team, err := s.db.Members(eng)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		if !slices.Contains(team, n) {
			out = append(out, n)
		}
	}
	return out, nil
}
