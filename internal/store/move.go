package store

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/workflow"
)

// moved is what a move did, for those who are told once its locks are free.
type moved struct {
	db.Move
	landed bool     // the new engagement has the finding
	done   bool     // the old one has it no more
	added  []string // who joined the new team
}

// MoveFinding moves finding dir of engagement engID to engagement to as u, a
// director or a lead of both: its text, files, evidence and threads, under the
// next free number there, as a draft without reviewers. The old folder is
// deleted, and the evidence that no other finding here has. addTeam puts its
// authors on the new team; without it an author who would not see the finding
// any more is a refusal, a co-author is not.
//
// A row (db.Move) goes first, then the files in one commit there, then the
// threads, the commit that deletes the folder here, its evidence here, and the
// end of the row. A failure before the first commit takes everything back. After
// it the finding takes no write here, and the same call goes on where the move
// stopped; so does the next start (finishMoves).
//
// Neither engagement's history, chat, events or notices name the other one.
func (s *Store) MoveFinding(engID, dir, to string, addTeam bool, u config.User) (FindingRef, error) {
	return s.moveFinding(engID, dir, to, addTeam, false, u)
}

// MoveFindingWithAll is MoveFinding, but without addTeam a missing co-author is
// a refusal too: a *MissingError names every author who is missing. A move that
// waits and has arrived ends all the same.
func (s *Store) MoveFindingWithAll(engID, dir, to string, addTeam bool, u config.User) (FindingRef, error) {
	return s.moveFinding(engID, dir, to, addTeam, true, u)
}

// MissingError refuses a move for the authors who would not see the finding in
// engagement To. It is a workflow.Denied.
type MissingError struct {
	Names []string // sorted
	To    string
}

func (e *MissingError) Error() string {
	return strings.Join(e.Names, ", ") + ": not on the team of " + e.To
}

func (e *MissingError) Unwrap() error { return &workflow.Denied{Reason: e.Error()} }

// moveFinding is MoveFinding, and with all MoveFindingWithAll.
func (s *Store) moveFinding(engID, dir, to string, addTeam, all bool, u config.User) (FindingRef, error) {
	if s.db == nil {
		return FindingRef{}, ErrNoDB
	}
	if err := s.movesBetween(u, engID, to); err != nil {
		return FindingRef{}, err
	}
	if _, err := s.Engagement(engID); err != nil {
		return FindingRef{}, err
	}
	open, waits, err := s.OpenMove(engID, dir)
	if err != nil {
		return FindingRef{}, err
	}
	if waits {
		if !workflow.AtLeast(s.In(u, open.ToEng), "director") {
			return FindingRef{}, NotTheirs(open.FromFid)
		}
		if open.ToEng != to {
			return FindingRef{}, &workflow.Denied{Reason: open.FromFid + " is being moved to " + open.ToEng + "; pick that"}
		}
		mv, err := s.moveAgain(open, u)
		if err != nil || mv.done {
			return s.tellMoved(mv, u, err)
		}
		// taken back: the finding is where it was, and moves anew
	}
	mv, err := s.moveNew(engID, dir, to, addTeam, all, u)
	return s.tellMoved(mv, u, err)
}

// movesBetween refuses u unless a director's rights are theirs in both
// engagements now (leadsNow): it is asked before the locks and under them. The
// answer is the same whether the other exists or not.
func (s *Store) movesBetween(u config.User, from, to string) error {
	refusal := &workflow.Denied{Reason: "only a director or a lead of both engagements can move a finding"}
	if err := s.leadsNow(u, from, refusal); err != nil {
		return err
	}
	return s.leadsNow(u, to, refusal)
}

// OpenMove is the move of finding dir (its folder, ID or number) of engID that
// is not finished; false when there is none. Its folder may be gone already.
func (s *Store) OpenMove(engID, dir string) (db.Move, bool, error) {
	if s.db == nil {
		return db.Move{}, false, ErrNoDB
	}
	open, err := s.db.OpenMoves()
	if err != nil {
		return db.Move{}, false, err
	}
	num, ok := idDigits(dir)
	if !ok {
		num, ok = idDigits("F-" + dir)
	}
	for _, m := range open {
		if n, has := idDigits(m.FromFid); ok && has && n == num && m.FromEng == engID {
			return m, true, nil
		}
	}
	return db.Move{}, false, nil
}

// NotFinished is the answer for a move that waits for its end.
func NotFinished(fid string) error {
	return &workflow.Denied{Reason: "the move of " + fid + " is not finished; press Move again", Err: ErrConflict}
}

// NotTheirs is NotFinished for a lead of the old engagement who does not lead
// the new one: a director began the move, and ends it.
func NotTheirs(fid string) error {
	return &workflow.Denied{Reason: "the move of " + fid + " is not finished; ask a director", Err: ErrConflict}
}

// tellMoved tells the pages and the subscribers what mv did, with no lock
// held, and returns the finding where it is now.
func (s *Store) tellMoved(mv moved, u config.User, err error) (FindingRef, error) {
	if !mv.landed {
		return FindingRef{}, err
	}
	s.notify(Change{Eng: mv.FromEng, Fid: mv.FromFid, Kind: ChangeContent})
	s.notify(Change{Eng: mv.ToEng, Fid: mv.ToFid, Kind: ChangeContent})
	if len(mv.added) > 0 {
		s.Emit(Event{Kind: EventTeam, Actor: u.Username, Token: u.Token, Eng: mv.ToEng, Added: mv.added})
	}
	if err != nil {
		return FindingRef{}, err
	}
	s.Log().Info("finding moved", "eng", mv.FromEng, "finding", mv.FromFid, "to", mv.ToEng, "to_finding", mv.ToFid, "user", u.Username)
	ref, err := s.Finding(mv.ToEng, mv.ToFid)
	if errors.Is(err, ErrNotFound) { // while the move waited for its end
		return ref, &workflow.Denied{Reason: mv.FromFid + " was moved to " + mv.ToEng + " and deleted there since", Err: ErrNotFound}
	}
	if err != nil {
		return ref, err
	}
	ev := userEvent(EventMoved, u, ref)
	s.Emit(ev)
	ev.Kind, ev.Eng, ev.Fid, ev.Dir = EventDeleted, mv.FromEng, mv.FromFid, mv.FromDir
	s.Emit(ev)
	return ref, nil
}

// step is the test hook's word on step.
func (s *Store) step(name string) {
	if s.moveStep != nil {
		s.moveStep(name)
	}
}

// mayMove is movesBetween, MoveBlock and MoveInto, and who joins the new team:
// with addTeam the authors who would not see the finding there. Without it a
// missing author is a refusal, and with all a missing co-author.
func (s *Store) mayMove(ref FindingRef, to string, addTeam, all bool, u config.User) (team []string, err error) {
	if err := s.movesBetween(u, ref.EngID, to); err != nil {
		return nil, err
	}
	if err := s.MoveBlock(ref, u); err != nil {
		return nil, err
	}
	missing, err := s.MoveInto(ref, to)
	if err != nil {
		return nil, err
	}
	if addTeam {
		return missing, nil
	}
	if all && len(missing) > 0 {
		return nil, &MissingError{Names: slices.Sorted(slices.Values(missing)), To: to}
	}
	if a := ref.F.Meta.Author; slices.Contains(missing, a) {
		return nil, &workflow.Denied{Reason: a + " is not on the team of " + to}
	}
	return nil, nil
}

// pointersIn are the evidence pointers among the attachments of finding dir. One
// that cannot be read, which a page lists as a text file, may be a pointer too:
// the first such error comes with the pointers of the others.
func (s *Store) pointersIn(engID, dir string) (ps []Pointer, unread error) {
	if !ValidID(engID) || !ValidID(dir) {
		return nil, ErrNotFound
	}
	ad := attachDir(engID, dir)
	ents, err := s.readDir(ad)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, pathless(err)
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || !attachmentRe.MatchString("attachments/"+e.Name()) {
			continue
		}
		info, err := e.Info()
		if err == nil && info.Size() > maxPointer {
			continue
		}
		var b []byte
		if err == nil {
			b, err = s.readFile(path.Join(ad, e.Name()))
		}
		if err != nil {
			if unread == nil {
				unread = pathless(err)
			}
			continue
		}
		if p, ok, _ := ParsePointer(b); ok {
			ps = append(ps, p)
		}
	}
	return ps, unread
}

// linkAll gives engagement to its own name for the bytes of ref's evidence
// (linkEvidence) and notes in brought the ones it did not hold before.
func (s *Store) linkAll(ref FindingRef, to string, brought *[]Pointer) error {
	ps, err := s.pointersIn(ref.EngID, ref.Dir)
	if err != nil {
		return err
	}
	for _, p := range ps {
		if !EvidenceHeld(s.repo.Dir, to, p) && !slices.Contains(*brought, p) {
			*brought = append(*brought, p)
		}
		if err := s.linkEvidence(ref.EngID, to, p); err != nil {
			return err
		}
	}
	return nil
}

// dropBrought removes the bytes ps from engagement eng, those that a finding
// there points at excepted. The caller holds its lock. What cannot be read is
// no reason to remove anything.
func (s *Store) dropBrought(eng string, ps []Pointer) {
	for _, p := range ps {
		if _, err := s.dropUnused(eng, p.SHA256, ""); err != nil {
			s.Log().Error("move: the evidence of a finding that did not move is not removed", "eng", eng, "err", err)
		}
	}
	if there, err := s.hasFolder(eng); err == nil && !there {
		s.root.Remove(evidenceDir(eng)) // deleted meanwhile: its folder does not come back, when empty
	}
}

// dropUnused removes the bytes sha from engagement eng, unless a finding there
// points at them; finding but ("": none) does not count. The caller holds the
// engagement's lock.
func (s *Store) dropUnused(eng, sha, but string) (gone bool, err error) {
	p := evidencePath(eng, sha)
	if _, err := s.root.Lstat(p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, pathless(err)
	}
	there, err := s.hasFolder(eng)
	if err != nil {
		return false, err
	}
	if there {
		if used, err := s.pointed(eng, sha, but); err != nil || used {
			return false, err
		}
	}
	if err := s.root.Remove(p); err != nil {
		return false, pathless(err)
	}
	return true, nil
}

// pointed reports whether a finding of eng other than but points at the bytes
// sha, one whose text does not read too (pointingAt leaves those out). An
// attachment that cannot be read may point at them: when no other one does, that
// is the error (PlaceError).
func (s *Store) pointed(eng, sha, but string) (bool, error) {
	dirs, err := s.FindingDirs(eng)
	if err != nil {
		return false, err
	}
	var unread error
	for _, d := range dirs {
		if but != "" && holdsID(d, but) {
			continue
		}
		ps, err := s.pointersIn(eng, d)
		if slices.ContainsFunc(ps, func(p Pointer) bool { return p.SHA256 == sha }) {
			return true, nil
		}
		if err != nil && unread == nil {
			unread = &PlaceError{eng, LogID(d), err}
		}
	}
	return false, unread
}

// moveNew is a move from its beginning. What can be refused is asked before
// the locks are taken, and the evidence is linked then: on a disk without
// links it is copied, and that can take minutes. Both are done again under the
// locks.
func (s *Store) moveNew(engID, dir, to string, addTeam, all bool, u config.User) (mv moved, err error) {
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return mv, err
	}
	if _, err := s.mayMove(ref, to, addTeam, all, u); err != nil {
		return mv, err
	}
	var brought []Pointer
	lerr := s.linkAll(ref, to, &brought)
	var ended []Event // of a merge that owed its database write
	defer func() {    // after the unlock
		for _, ev := range ended {
			s.Emit(ev)
		}
	}()
	defer s.lockTwo(engID, to)()
	keep := false // the row stays, and the bytes with it
	defer func() {
		if err != nil && !mv.landed && !keep {
			s.dropBrought(to, brought)
		}
	}()
	if lerr != nil {
		return mv, lerr
	}
	if moving, err := s.db.Moving(engID, ref.F.Meta.ID); err != nil {
		return mv, err
	} else if moving { // another request's, since OpenMove
		keep = true
		return mv, NotFinished(ref.F.Meta.ID)
	}
	if ended, err = s.endMerges(engID, ref.F.Meta.ID); err != nil {
		return mv, err
	}
	ref, raw, err := s.read(engID, ref.Dir, nil)
	if err != nil {
		return mv, err
	}
	team, err := s.mayMove(ref, to, addTeam, all, u)
	if err != nil {
		return mv, err
	}
	// what was purged or removed here while this waited for the locks does not
	// stay there
	ps, err := s.pointersIn(ref.EngID, ref.Dir)
	if err != nil {
		return mv, err
	}
	var stale []Pointer
	brought = slices.DeleteFunc(brought, func(p Pointer) bool {
		if slices.Contains(ps, p) && EvidenceHeld(s.repo.Dir, engID, p) {
			return false
		}
		stale = append(stale, p)
		return true
	})
	s.dropBrought(to, stale)
	fromHead, err := s.freshHead(engID)
	if err != nil {
		return mv, err
	}
	toHead, err := s.freshHead(to)
	if err != nil {
		return mv, err
	}
	next, err := s.nextNumber(to)
	if err != nil {
		return mv, err
	}
	fid := numberID(next)
	mv.Move = db.Move{FromEng: engID, FromFid: ref.F.Meta.ID, FromDir: ref.Dir, ToEng: to, ToFid: fid, ToDir: fid + "-" + Slug(ref.F.Meta.Title),
		By: u.Username, At: time.Now().UTC().Format(time.RFC3339), Team: team}
	if err := s.beginMove(mv.Move, ref); err != nil {
		return mv, err
	}
	s.step("row")

	landed, sure, err := s.moveFiles(mv.Move, ref, raw, &brought, func() error {
		return errors.Join(s.unmoved(engID, fromHead), s.unmoved(to, toHead))
	}, u.GitAuthor())
	mv.landed = landed
	switch {
	case landed:
	case !sure: // nobody knows whether the commit stands: the next start asks again
		keep = true
		s.Log().Error("move: whether the finding is in the new engagement is not known", "eng", engID, "finding", mv.FromFid, "err", err)
		return mv, NotFinished(mv.FromFid)
	default:
		if derr := s.db.TxFor(engID, func(tx *db.Tx) error { return tx.DropMove(engID, mv.FromFid) }); derr != nil {
			s.Log().Error("move: the row of a move that failed is not removed", "eng", engID, "finding", mv.FromFid, "err", derr)
			keep = true
			return mv, errors.Join(err, NotFinished(mv.FromFid))
		}
		return mv, err
	}
	s.step("target")
	mv.added, err = s.finishMove(mv.Move, u.GitAuthor())
	return mv, s.ended(&mv, err)
}

// ended notes whether the move mv ended; err is what stopped it.
func (s *Store) ended(mv *moved, err error) error {
	if err != nil {
		s.Log().Error("move: a move is not finished", "eng", mv.FromEng, "finding", mv.FromFid, "to", mv.ToEng, "to_finding", mv.ToFid, "err", pathless(err))
		return NotFinished(mv.FromFid)
	}
	mv.done = true
	return nil
}

// beginMove writes the row of m, in the transaction that sees both engagements
// open and the finding ref still a draft or in verification: a step of the
// workflow takes no lock.
func (s *Store) beginMove(m db.Move, ref FindingRef) error {
	return s.db.TxFor(m.FromEng, func(tx *db.Tx) error {
		for _, eng := range []string{m.FromEng, m.ToEng} {
			if err := archivedIn(tx, eng); err != nil {
				return err
			}
		}
		st, err := tx.State(m.FromEng, m.FromFid)
		if err != nil {
			return err
		}
		now := ref.F.Meta
		applyState(&now, st, ref.Full, s.Flow())
		if err := movable(now); err != nil {
			return err
		}
		return tx.PutMove(m)
	})
}

// moveFiles brings ref's evidence and files into the new engagement, in one
// commit. unmoved is asked right before it. landed: the commit stands. sure is
// false when git does not say so either way; else a failure leaves no file.
func (s *Store) moveFiles(m db.Move, ref FindingRef, raw []byte, brought *[]Pointer, unmoved func() error, a gitrepo.Author) (landed, sure bool, err error) {
	if err := s.linkAll(ref, m.ToEng, brought); err != nil {
		return false, true, err
	}
	s.step("evidence")
	folder := path.Dir(findingPath(m.ToEng, m.ToDir))
	prev, err := s.copyFiles(m, ref, raw)
	if err == nil {
		err = unmoved()
	}
	if err != nil {
		return false, true, errors.Join(err, pathless(s.root.RemoveAll(folder)))
	}
	s.step("files")
	err = s.commit(prev, movedHere(m.ToFid), a, folder)
	if err == nil {
		return true, true, nil
	}
	// git can report an error for a commit that stands (a timeout)
	there, ferr := s.folderOf(m.ToEng, m.ToFid)
	switch {
	case ferr != nil:
		return false, false, errors.Join(err, ferr)
	case there == "":
		return false, true, err
	}
	repo, rerr := s.EngRepo(m.ToEng)
	if rerr == nil {
		_, rerr = repo.RestoreHead() // commit took the files away
	}
	if rerr != nil {
		return false, false, errors.Join(err, rerr)
	}
	return true, true, nil
}

// copyFiles writes ref's files into the new folder of m: finding.md with the
// new number and the new engagement's names among its template's values, every
// other byte as it is, and the attachments, one in memory at a time. prev names
// them for commit.
func (s *Store) copyFiles(m db.Move, ref FindingRef, raw []byte) (prev map[string][]byte, err error) {
	to, err := s.Engagement(m.ToEng)
	if err != nil {
		return nil, err
	}
	text, err := renumbered(raw, m.ToFid, s.takenAsks(ref.F.Meta), to)
	if err != nil {
		return nil, err
	}
	as, err := s.AttachmentsOf(ref)
	if err != nil {
		return nil, err
	}
	rel := findingPath(m.ToEng, m.ToDir)
	dirs := path.Dir(rel)
	if len(as) > 0 {
		dirs = attachDir(m.ToEng, m.ToDir)
	}
	if err := s.root.MkdirAll(dirs, 0o700); err != nil {
		return nil, err
	}
	prev = map[string][]byte{rel: nil}
	if err := s.writeFile(rel, text); err != nil {
		return nil, err
	}
	for _, at := range as {
		b, err := s.readAttachment(ref.EngID, ref.Dir, "attachments/"+at.Name, 0)
		if err != nil {
			return nil, err
		}
		p := path.Join(attachDir(m.ToEng, m.ToDir), at.Name)
		if err := s.writeFile(p, b); err != nil {
			return nil, err
		}
		prev[p] = nil
	}
	return prev, nil
}

// renumbered is the finding file raw with another ID, and with the names of
// engagement to in its template_fields, those its template asks for (fieldsIn).
// Every other byte stays: Bytes would write a layout of the file's own anew.
func renumbered(raw []byte, id string, asks []string, to Engagement) ([]byte, error) {
	f, err := finding.Parse(raw)
	if err != nil {
		return nil, err
	}
	was := f.RawMeta()
	now, err := finding.SpliceKey(was, "id", id)
	if err != nil {
		return nil, err
	}
	values, named := fieldsIn(f.Meta, asks, to)
	var fields any // nil: none is left
	if len(values) > 0 {
		fields = finding.OrderedMap(finding.Placeholders, values)
	}
	if named {
		if now, err = finding.SpliceKey(now, TemplateFieldsKey, fields); err != nil {
			return nil, err
		}
	}
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	out := raw
	switch {
	case bytes.Contains(raw, []byte(was)):
		out = bytes.Replace(raw, []byte(was), []byte(now), 1)
	case bytes.Contains(raw, []byte(crlf(was))):
		out = bytes.Replace(raw, []byte(crlf(was)), []byte(crlf(now)), 1)
	default: // line endings of both kinds
		if err := f.SetMeta("id", id); err != nil {
			return nil, err
		}
		if named {
			if err := f.SetMeta(TemplateFieldsKey, fields); err != nil {
				return nil, err
			}
		}
		out = f.Bytes()
	}
	if got, err := finding.Parse(out); err != nil || got.Meta.ID != id {
		return nil, errors.Join(errors.New("the finding's number cannot be changed in its file"), err)
	}
	return out, nil
}

// folderOf is the folder that holds finding id in the engagement's last commit
// ("": none). A git that does not answer is an error, never "none".
func (s *Store) folderOf(engID, id string) (string, error) {
	repo, err := s.EngRepo(engID)
	if err != nil {
		return "", err
	}
	names, err := repo.ListTree("HEAD", "findings")
	if err != nil {
		return "", err
	}
	for _, n := range names {
		if holdsID(n, id) {
			return n, nil
		}
	}
	return "", nil
}

// finishMove does what is left of the move m once its files are committed in
// the new engagement: the threads and the team, the deletion of the old folder
// and of its evidence, the end of the row. Each step can be made twice. added
// are the accounts that joined the team. The caller holds both locks.
func (s *Store) finishMove(m db.Move, a gitrepo.Author) (added []string, err error) {
	team, err := s.enabledOf(m.Team)
	if err != nil {
		return nil, err
	}
	if added, err = s.moveTalk(m, team, a); err != nil {
		return nil, err
	}
	s.step("talk")
	// before its folder goes: a hand can have changed the finding in the new
	// engagement since
	had, herr := s.pointersIn(m.FromEng, m.FromDir)
	if err := s.dropMoved(m, a); err != nil {
		return added, err
	}
	s.step("source")
	s.dropCarried(m, had, herr)
	err = s.db.TxFor(m.FromEng, func(tx *db.Tx) error {
		if err := tx.EndMove(m.FromEng, m.FromFid); err != nil {
			return err
		}
		return tx.Audit(m.By, "finding.move", m.FromEng+"/"+m.FromFid, m.ToEng+"/"+m.ToFid)
	})
	if err == nil {
		s.step("done")
	}
	return added, err
}

// enabledOf are the names that are enabled accounts now.
func (s *Store) enabledOf(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	users, err := s.db.Users()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		if slices.ContainsFunc(users, func(u config.User) bool { return u.Username == n && !u.Disabled }) {
			out = append(out, n)
		}
	}
	return out, nil
}

// moveTalk is the first step of finishMove: the threads, the team and the
// event in the new finding's chat, in one transaction. The event says that the
// team was added: a director can have taken somebody off it since.
func (s *Store) moveTalk(m db.Move, team []string, a gitrepo.Author) (added []string, err error) {
	at, err := time.Parse(time.RFC3339, m.At)
	if err != nil { // a row changed by hand
		at = time.Now().UTC().Truncate(time.Second)
	}
	ev := chat.Message{ID: chat.NewID(), TS: at, User: m.By, Event: EventMove}
	if a.Name == m.By {
		ev.Token = a.Token
	}
	err = s.db.TxFor(m.ToEng, func(tx *db.Tx) error {
		added = nil
		if err := tx.MoveTalk(m); err != nil {
			return err
		}
		msgs, err := tx.Messages(m.ToEng, m.ToFid)
		if err != nil || slices.ContainsFunc(msgs, func(x chat.Message) bool { return x.Event == EventMove }) {
			return err
		}
		on, err := tx.Members(m.ToEng)
		if err != nil {
			return err
		}
		for _, n := range team {
			if !slices.Contains(on, n) {
				added = append(added, n)
			}
		}
		if err := tx.AddMembers(m.ToEng, team...); err != nil {
			return err
		}
		if len(team) > 0 {
			if err := tx.Audit(m.By, "eng.member.add", m.ToEng, strings.Join(team, ", ")); err != nil {
				return err
			}
		}
		return tx.AddMessage(m.ToEng, m.ToFid, ev)
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}

// dropMoved is the second step of finishMove: it deletes the finding's folder
// in the old engagement, with one commit. None there: it is done already.
func (s *Store) dropMoved(m db.Move, a gitrepo.Author) error {
	dir, err := s.folderOf(m.FromEng, m.FromFid)
	if err != nil || dir == "" {
		return err
	}
	repo, err := s.EngRepo(m.FromEng)
	if err != nil {
		return err
	}
	files, err := repo.Files("HEAD", "findings/"+dir)
	if err != nil {
		return err
	}
	err = pathless(s.root.RemoveAll(path.Dir(findingPath(m.FromEng, dir))))
	if err == nil {
		err = repo.Commit(files, m.FromFid+": moved to another engagement", a)
	}
	s.Invalidate(m.FromEng)
	if err == nil {
		return nil
	}
	repo.Unstage(files)
	if _, rerr := repo.RestoreHead(); rerr != nil {
		return errors.Join(err, rerr)
	}
	// git can report an error for a commit that stands
	if left, ferr := s.folderOf(m.FromEng, m.FromFid); ferr == nil && left == "" {
		return nil
	}
	return err
}

// dropCarried removes from the old engagement of m the evidence that the finding
// took along: had, what its folder there pointed at (herr: not all was read), and
// what its files in the new one point at, for a call that finds the old folder
// gone. Bytes that a finding there points at stay (dropUnused), and so do those
// the new engagement does not hold: they are the last ones. What is not removed
// does not stop the move: a purge in the new engagement reaches it (purgeBefore).
func (s *Store) dropCarried(m db.Move, had []Pointer, herr error) {
	has, err := s.pointersIn(m.ToEng, m.ToDir)
	err = errors.Join(herr, err)
	for _, p := range append(had, has...) {
		if EvidenceHeld(s.repo.Dir, m.ToEng, p) {
			_, derr := s.dropUnused(m.FromEng, p.SHA256, "")
			err = errors.Join(err, derr)
		}
	}
	if err != nil {
		s.Log().Error("move: the evidence of a moved finding is left in its old engagement", "eng", m.FromEng, "finding", m.FromFid, "err", pathless(err))
	}
}

// errMoveLost: neither engagement of an open move has the finding.
var errMoveLost = errors.New("the finding is in neither engagement")

// movedHere is the message of the commit that brings a finding.
func movedHere(fid string) string { return fid + ": moved here" }

// arrived reports whether the commit that brought the finding of m is in the
// new engagement's history. The finding can be gone there since, deleted or
// given another number by hand. The database is not asked, for a restored one
// can be ahead of the files.
func (s *Store) arrived(m db.Move) (bool, error) {
	repo, err := s.EngRepo(m.ToEng)
	if err != nil {
		return false, err
	}
	es, err := repo.LogFile(path.Join("findings", m.ToDir, "finding.md"))
	return slices.ContainsFunc(es, func(e gitrepo.LogEntry) bool { return e.Subject == movedHere(m.ToFid) }), err
}

// settleMove ends the open move m one way or the other: finished when the new
// engagement has the finding or had it (arrived), taken back when it never got
// there. When the old one has it neither, nothing is changed (errMoveLost):
// somebody has to look. The caller holds both locks.
func (s *Store) settleMove(m db.Move, a gitrepo.Author) (finished bool, added []string, err error) {
	// by its number: a director can have renamed the new folder since
	there, err := s.folderOf(m.ToEng, m.ToFid)
	if err != nil {
		return false, nil, err
	}
	if there != "" {
		m.ToDir = there
		added, err = s.finishMove(m, a)
		return err == nil, added, err
	}
	if was, err := s.arrived(m); err != nil {
		return false, nil, err
	} else if was {
		added, err = s.finishMove(m, a)
		return err == nil, added, err
	}
	here, err := s.folderOf(m.FromEng, m.FromFid)
	if err != nil {
		return false, nil, err
	}
	if here == "" {
		return false, nil, errMoveLost
	}
	m.FromDir = here
	err = s.db.TxFor(m.FromEng, func(tx *db.Tx) error {
		if err := tx.TakeBackTalk(m, EventMove); err != nil {
			return err
		}
		return tx.DropMove(m.FromEng, m.FromFid)
	})
	if err != nil {
		return false, nil, err
	}
	// its evidence is of no use there
	ps, err := s.pointersIn(m.FromEng, here)
	s.dropBrought(m.ToEng, ps)
	if err != nil {
		s.Log().Error("move: the evidence of a finding that did not move is not removed", "eng", m.ToEng, "err", &PlaceError{m.FromEng, m.FromFid, err})
	}
	return false, nil, nil
}

// finishMoves ends the moves that a stop cut off (settleMove) and returns the
// findings whose move it finished. Each work tree is at its last commit by
// then. A move that is done is never looked at: a folder that a hand put back
// stays. One that can't be settled keeps its row for the next start.
func (s *Store) finishMoves() (finished []string, err error) {
	open, err := s.db.OpenMoves()
	if err != nil {
		return nil, err
	}
	for _, m := range open {
		eng, fid := shownEng(m.FromEng), LogID(m.FromFid)
		// the row is data (a database can be restored from an uploaded backup):
		// its names are checked before they reach a path
		if !validMove(m) {
			s.Log().Warn("start: a move that names no finding is dropped; nothing was changed", "eng", eng, "finding", fid)
			if err := s.db.Tx(func(tx *db.Tx) error { return tx.DropMove(m.FromEng, m.FromFid) }); err != nil {
				s.Log().Error("start: the row of a move is not removed", "eng", eng, "finding", fid, "err", err)
			}
			continue
		}
		unlock := s.lockTwo(m.FromEng, m.ToEng)
		done, _, err := s.settleMove(m, System)
		unlock()
		log := []any{"eng", eng, "finding", fid, "to", m.ToEng, "to_finding", m.ToFid}
		switch {
		case err != nil:
			s.Log().Error("start: a move that a stop cut off is not settled", append(log, "err", pathless(err))...)
		case done:
			finished = append(finished, m.ToEng+"/"+m.ToFid)
			if err := s.db.Audit(System.Name, "system.repair", m.ToEng+"/"+m.ToFid, "a move was finished"); err != nil {
				s.Log().Error("start: a repair is not in the audit log", "eng", m.ToEng, "finding", m.ToFid, "err", err)
			}
			s.Log().Warn("start: a move that a stop cut off was finished", log...)
		default:
			s.Log().Warn("start: a move that a stop cut off was taken back", log...)
		}
	}
	return finished, nil
}

// validMove reports whether the names in m can be those of a move.
func validMove(m db.Move) bool {
	return validPlace(m.FromEng, m.FromFid, m.FromDir) && validPlace(m.ToEng, m.ToFid, m.ToDir) && m.FromEng != m.ToEng
}

// validPlace reports whether the names, which come from the row of a move, can
// be those of a finding.
func validPlace(eng, fid, dir string) bool {
	return ValidID(eng) && idOnlyRe.MatchString(fid) && holdsID(dir, fid) && !strings.ContainsAny(dir, `/\`)
}

// moveAgain ends the open move m for u, who pressed Move again. mv.done is
// false without an error when it was taken back.
func (s *Store) moveAgain(m db.Move, u config.User) (mv moved, err error) {
	if !validMove(m) { // the next start drops it
		return mv, NotFinished(m.FromFid)
	}
	defer s.lockTwo(m.FromEng, m.ToEng)()
	if err := s.movesBetween(u, m.FromEng, m.ToEng); err != nil {
		return mv, err
	}
	now, ok, err := s.db.MoveFrom(m.FromEng, m.FromFid)
	if err != nil || !ok { // taken back meanwhile
		return mv, err
	}
	mv.Move = now
	if now.Done { // another request ended it, and said so
		return mv, movedAway()
	}
	for _, eng := range []string{m.FromEng, m.ToEng} {
		if err := s.writable(eng); err != nil {
			return mv, err
		}
	}
	finished, added, err := s.settleMove(now, u.GitAuthor())
	if err == nil && !finished {
		return moved{}, nil
	}
	mv.landed, mv.added = true, added
	return mv, s.ended(&mv, err)
}
