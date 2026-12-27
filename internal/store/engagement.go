package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// EngagementIDs lists the engagement folders (sorted), without reading them.
func (s *Store) EngagementIDs() ([]string, error) {
	ents, err := s.readDir("engagements")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && ValidID(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

func (s *Store) ListEngagements() ([]Engagement, error) {
	ids, err := s.EngagementIDs()
	if err != nil {
		return nil, err
	}
	var out []Engagement
	for _, id := range ids {
		eng, err := s.Engagement(id)
		if err != nil {
			if !errors.Is(err, ErrNotFound) {
				s.Log().Warn("skip engagement", "eng", id, "err", err)
			}
			continue
		}
		out = append(out, eng)
	}
	return out, nil
}

func (s *Store) Engagement(id string) (Engagement, error) {
	if !ValidID(id) {
		return Engagement{}, ErrNotFound
	}
	b, err := s.readFile(path.Join(engDir(id), "engagement.yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		return Engagement{}, ErrNotFound
	}
	if err != nil {
		return Engagement{}, err
	}
	e, err := ParseEngagement(b)
	if err != nil {
		return Engagement{}, fmt.Errorf("engagement %s: %w", id, err)
	}
	e.ID = id
	e.Archived = s.Archived(id)
	return e, nil
}

// ParseEngagement reads an engagement.yaml. An ai key without a value or
// with an empty one, and the key in another letter case (AI, Ai), read as
// the value "~", which no check accepts and AIOff reads as off: a switch
// someone began to write, or wrote badly, never reads as on.
func ParseEngagement(b []byte) (Engagement, error) {
	var e Engagement
	if err := yaml.Unmarshal(b, &e); err != nil {
		return e, err
	}
	var keys map[string]any
	if yaml.Unmarshal(b, &keys) == nil {
		for k, v := range keys {
			switch {
			case k == "ai" && (v == nil || v == ""):
				e.AI = "~"
			case k != "ai" && strings.EqualFold(k, "ai"):
				e.AI = "~"
			}
		}
	}
	return e, nil
}

// noAI reports whether engagement id takes no AI, read from its
// engagement.yaml now. A file that cannot be read or parsed counts as off.
func (s *Store) noAI(id string) bool {
	b, err := s.readFile(path.Join(engDir(id), "engagement.yaml"))
	if err != nil {
		return true
	}
	e, err := ParseEngagement(b)
	return err != nil || e.AIOff()
}

// MaxNewID is how many characters the ID of a new engagement has at most. It
// is the name of a folder, which a disk limits, and stands in addresses and
// tables.
const MaxNewID = 64

// checkNewID refuses an ID that a new engagement cannot have. The length is no
// part of ValidID: an engagement from before there was a limit keeps its ID.
func checkNewID(id string) error {
	if !ValidID(id) {
		return fmt.Errorf("%w: invalid engagement id %q", ErrInvalidValue, id)
	}
	if len(id) > MaxNewID {
		return fmt.Errorf("%w: engagement ID: at most %d characters", ErrInvalidValue, MaxNewID)
	}
	return nil
}

// CreateEngagement creates engagement e, without a team, as who: an account that
// may (MayCreate), or a git author.
func (s *Store) CreateEngagement(e Engagement, who Actor) error {
	a := who.GitAuthor()
	if err := checkNewID(e.ID); err != nil {
		return err
	}
	if s.rootErr != nil {
		return s.rootErr
	}
	if e.Type == "" {
		e.Type = "pentest"
	}
	// told once it is whole and its lock released (this runs after unlock)
	made := false
	defer func() {
		if made {
			s.Emit(Event{Kind: EventEngCreated, Actor: a.Name, Token: a.Token, Eng: e.ID, Title: e.Name, Type: e.Type, Source: e.Source})
		}
	}()
	unlock := s.lockNew(e.ID)
	defer unlock()
	if u, ok := who.(config.User); ok {
		if u, err := s.inNow(u, ""); err != nil {
			return err
		} else if !MayCreate(u) {
			return errCreate
		}
	}
	dir := engDir(e.ID)
	if there, err := s.hasFolder(e.ID); err != nil {
		return err
	} else if there {
		// said here, under the lock: a caller that looks after a failure
		// cannot tell whose engagement it finds
		if _, err := s.Engagement(e.ID); err == nil {
			return ErrEngagementTaken
		}
		return fmt.Errorf("engagement %s already exists", e.ID)
	}
	if err := s.unused(e.ID); err != nil {
		return err
	}
	b, err := yaml.Marshal(e)
	if err != nil {
		return err
	}
	// first: an engagement a stop cut off here is finished at the next start,
	// without another's rows, issued reports and evidence
	if err := s.purge(e.ID); err != nil {
		return err
	}
	if err := s.dropEvidence(e.ID); err != nil {
		return err
	}
	if err := s.root.MkdirAll(path.Join(dir, "findings"), 0o700); err != nil {
		return err
	}
	if err := s.writeFile(path.Join(dir, "engagement.yaml"), b); err != nil {
		s.root.RemoveAll(dir)
		return err
	}
	if err := s.newEngagementRepo(e.ID, []string{"engagement.yaml"}, "engagement "+e.ID+": create", a); err != nil {
		return err
	}
	made = true
	return nil
}

// hasFolder reports whether engagement id has a folder. Only "no such file"
// says that it has none: a new engagement removes the rows and the evidence
// left under its ID, and after any other error they may be a live one's.
func (s *Store) hasFolder(id string) (bool, error) {
	_, err := s.root.Lstat(engDir(id))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// purge drops leftover state, chat and issued reports of a deleted engagement
// with the same id, so a new engagement never inherits them.
func (s *Store) purge(engID string) error {
	if s.db != nil {
		if err := s.db.TxFor(engID, func(tx *db.Tx) error { return tx.Purge(engID) }); err != nil {
			return err
		}
	}
	return s.dropIssued(engID)
}

// ClearOldRows drops the rows a deleted engagement with the same ID left for
// the cut-off engagement id: CreateEngagement clears them first, but 1.0 did
// it last. An engagement that has anything in findings/ keeps its rows: they
// may be its own.
func (s *Store) ClearOldRows(id string) error {
	if _, err := s.Engagement(id); err != nil {
		return nil // no list shows it, and a new one with its ID is refused
	}
	ents, err := s.readDir(path.Join(engDir(id), "findings"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(ents) > 0 {
		return nil
	}
	return s.purge(id)
}

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func validDate(d string) bool {
	if d == "" {
		return true
	}
	_, err := time.Parse("2006-01-02", d)
	return dateRe.MatchString(d) && err == nil
}

// errUnspliced refuses a change of an engagement.yaml that finding.SpliceKey
// cannot rewrite.
var errUnspliced = fmt.Errorf("%w: engagement.yaml is not written one key per line, each at the first column; change it on the server", ErrInvalidValue)

var errChangeEng = &workflow.Denied{Reason: "only a director or a lead can change the engagement"}

// UpdateEngagement saves an engagement's name, client, dates, brand, overall
// risk and testers (directors) in its engagement.yaml, with one commit. Id,
// type and source stay. Only the lines of a value that changed are rewritten
// (finding.SpliceKey): the file keeps its comments, its other keys and its
// order. An emptied date, brand, risk or testers takes its key away, so a
// caller starts from the engagement as it is. A file the splice cannot rewrite
// is refused.
func (s *Store) UpdateEngagement(e Engagement, u config.User) error {
	return s.updateEngagement(nil, e, u)
}

// ChangeEngagement is UpdateEngagement of what differs between was, the
// engagement as the caller read it, and e. Every other value stays as the file
// has it under the lock, also one that somebody else saved since.
func (s *Store) ChangeEngagement(was, e Engagement, u config.User) error {
	return s.updateEngagement(&was, e, u)
}

// changedFrom is e with the value of cur for every setting that is the same in
// was.
func (e Engagement) changedFrom(was, cur Engagement) Engagement {
	for _, f := range []struct {
		now      *string
		was, cur string
	}{{&e.Name, was.Name, cur.Name}, {&e.Client, was.Client, cur.Client}, {&e.Start, was.Start, cur.Start}, {&e.End, was.End, cur.End}, {&e.Brand, was.Brand, cur.Brand}, {(*string)(&e.Risk), string(was.Risk), string(cur.Risk)}, {(*string)(&e.Testers), string(was.Testers), string(cur.Testers)}} {
		if *f.now == f.was {
			*f.now = f.cur
		}
	}
	return e
}

// updateEngagement is ChangeEngagement; without was, e is written as it is.
func (s *Store) updateEngagement(was *Engagement, e Engagement, u config.User) error {
	if !workflow.AtLeast(s.In(u, e.ID), "director") {
		return errChangeEng
	}
	return s.editEngagement(e.ID, "engagement "+e.ID+": settings", u, func(prev string, cur Engagement) (string, error) {
		if err := s.leadsNow(u, e.ID, errChangeEng); err != nil {
			return "", err
		}
		if was != nil {
			e = e.changedFrom(*was, cur)
		}
		e.Name, e.Client = strings.TrimSpace(e.Name), strings.TrimSpace(e.Client)
		e.Type, e.Source = cur.Type, cur.Source // fixed at creation
		e.AI = cur.AI                           // its own switch (SetEngagementAI)
		if e.Testers != cur.Testers {           // an unchanged one stays as it is
			e.Testers = NameLine(CleanTitle(string(e.Testers)))
		}
		if err := CheckEngagement(&cur, e); err != nil {
			return "", err
		}
		if p := RiskProblem(s.Config(), &cur, e); p != "" {
			return "", fmt.Errorf("%w: %s", ErrInvalidValue, p)
		}
		next := prev
		for _, kv := range []struct {
			key, was, now string
			always        bool // written also when empty
		}{{"name", cur.Name, e.Name, true}, {"client", cur.Client, e.Client, true}, {"start", cur.Start, e.Start, false}, {"end", cur.End, e.End, false}, {"brand", cur.Brand, e.Brand, false}, {"risk", string(cur.Risk), string(e.Risk), false}, {"testers", string(cur.Testers), string(e.Testers), false}} {
			if kv.was == kv.now {
				continue
			}
			var v any = kv.now
			if kv.now == "" && !kv.always {
				v = nil
			}
			var err error
			if next, err = finding.SpliceKey(next, kv.key, v); err != nil {
				return "", errUnspliced
			}
		}
		if next == prev {
			return prev, nil
		}
		// the file must read back as the values saved
		got, err := ParseEngagement([]byte(next))
		if want := (Engagement{Name: e.Name, Client: e.Client, Type: e.Type, Source: e.Source, Start: e.Start, End: e.End, AI: e.AI, Brand: e.Brand, Risk: e.Risk, Testers: e.Testers}); err != nil || got != want {
			return "", errUnspliced
		}
		return next, nil
	})
}

// SetEngagementAI turns AI on or off for engagement id (directors): the ai
// key of its engagement.yaml, with one commit and one audit row. Off, no AI
// rule and no Fix with AI runs on its findings, and none of their text goes
// to the provider. Only the key's line is rewritten (finding.SpliceKey): on
// takes the key away. A switch that is there already is no commit.
func (s *Store) SetEngagementAI(id string, on bool, u config.User) error {
	if !workflow.AtLeast(s.In(u, id), "director") {
		return errChangeEng
	}
	var v any // on: no key
	word := "on"
	if !on {
		v, word = "off", "off"
	}
	changed := false
	err := s.editEngagement(id, "engagement "+id+": AI "+word, u, func(prev string, cur Engagement) (string, error) {
		if err := s.leadsNow(u, id, errChangeEng); err != nil {
			return "", err
		}
		if cur.AIOff() == !on && (cur.AI == "" || cur.AI == "on" || cur.AI == "off") {
			return prev, nil
		}
		changed = true
		next, err := finding.SpliceKey(prev, "ai", v)
		if err != nil {
			return "", errUnspliced
		}
		// the file must read back as the switch set, with every other value kept
		want := cur
		want.AI = ""
		if !on {
			want.AI = "off"
		}
		if got, err := ParseEngagement([]byte(next)); err != nil || got != want {
			return "", errUnspliced
		}
		return next, nil
	})
	if err != nil || !changed || s.db == nil {
		return err
	}
	// the commit stands, with or without the line
	s.audit(u.Username, "eng.ai", id, word)
	return nil
}
