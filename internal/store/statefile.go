package store

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"slices"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// StateFileName is the file with the engagement's workflow state that
// Archive commits at the top of its repository.
const StateFileName = "workflow.yaml"

// stateFileHead is the comment the file starts with.
const stateFileHead = "# Written by YARS. YARS does not read it.\n"

// stateFile is the content of the file: who and when. It holds no chat and
// no reason of a return, a withdrawal or a dismissal: what is committed is
// in every clone for good. Findings is a list, not a map: two folders can
// have one ID after an old push.
type stateFile struct {
	Engagement string         `yaml:"engagement"`
	Workflow   string         `yaml:"workflow"`
	Archived   *stateStep     `yaml:"archived,omitempty"`
	Findings   []stateFinding `yaml:"findings"`
}

// stateStep is who did something and when (RFC 3339, as the database has
// it).
type stateStep struct {
	By string `yaml:"by,omitempty"`
	At string `yaml:"at,omitempty"`
}

// stateFinding is one finding, or the folder of one that does not read.
type stateFinding struct {
	ID         string           `yaml:"id,omitempty"`
	Folder     string           `yaml:"folder,omitempty"`
	Unreadable bool             `yaml:"unreadable,omitempty"`
	Title      string           `yaml:"title,omitempty"`
	Status     string           `yaml:"status,omitempty"`
	Author     string           `yaml:"author,omitempty"`
	CoAuthors  []string         `yaml:"co_authors,omitempty"`
	FoundBy    []string         `yaml:"found_by,omitempty"`
	SignedOff  []string         `yaml:"signed_off,omitempty"`
	Approved   *stateStep       `yaml:"approved,omitempty"`
	Withdrawn  *stateWithdrawal `yaml:"withdrawn,omitempty"`
	Retest     *stateRetest     `yaml:"retest,omitempty"`
	Dismissed  []stateDismissal `yaml:"dismissed,omitempty"`
}

// stateWithdrawal is who withdrew a finding, when, and as what. Its reason
// is not here (stateFile).
type stateWithdrawal struct {
	stateStep   `yaml:",inline"`
	Type        string `yaml:"type,omitempty"`
	DuplicateOf string `yaml:"duplicate_of,omitempty"`
}

// stateRetest is the finding a retest copy was made from (engagement and
// folder) and the result ("" = none yet).
type stateRetest struct {
	Of     string `yaml:"of"`
	Result string `yaml:"result"`
}

type stateDismissal struct {
	Rule      string `yaml:"rule"`
	Level     string `yaml:"level"`
	stateStep `yaml:",inline"`
}

// StateFile is the text of that file as the state is now. It reads the
// findings and the database and takes no lock: the caller holds the
// engagement's.
func (s *Store) StateFile(engID string) ([]byte, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	meta, err := s.db.EngMeta(engID)
	if err != nil {
		return nil, err
	}
	dirs, err := s.FindingDirs(engID)
	if err != nil {
		return nil, err
	}
	refs, err := s.ListFindings(engID)
	if err != nil {
		return nil, err
	}
	// after the findings: a step writes its status and its chat row at once,
	// so each status read above has its row here
	msgs, err := s.db.AllMessages(engID)
	if err != nil {
		return nil, err
	}
	dismissed, err := s.db.EngDismissals(engID)
	if err != nil {
		return nil, err
	}
	out := stateFile{Engagement: engID, Workflow: s.Flow().Name()}
	if meta.Archived {
		out.Archived = &stateStep{By: meta.ArchivedBy, At: meta.ArchivedAt}
	}
	read := map[string]finding.Meta{}
	for _, ref := range refs {
		read[ref.Dir] = ref.F.Meta
	}
	for _, dir := range dirs {
		m, ok := read[dir]
		if !ok { // ListFindings logs it and leaves it out
			out.Findings = append(out.Findings, stateFinding{Folder: dir, Unreadable: true})
			continue
		}
		out.Findings = append(out.Findings, findingState(m, msgs[m.ID], dismissed[m.ID]))
	}
	var buf bytes.Buffer
	buf.WriteString(stateFileHead)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ZipState is the workflow.yaml a Full ZIP gets in place of the repository's:
// the state as it is now. nil: the repository's own is the right one (the
// engagement is archived and has the file). The caller holds the engagement's
// lock.
func (s *Store) ZipState(engID string) ([]byte, error) {
	m, err := s.EngMeta(engID)
	if err != nil {
		return nil, err
	}
	if m.Archived { // an open one can have an old file that a reopening left
		_, err := s.readFile(path.Join(engDir(engID), StateFileName))
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return s.StateFile(engID)
}

// commitState writes the file as the state is now and commits it as u. The
// caller holds the engagement's lock.
func (s *Store) commitState(engID string, u config.User) error {
	b, err := s.StateFile(engID)
	if err != nil {
		return err
	}
	rel := path.Join(engDir(engID), StateFileName)
	prev, err := s.readFile(rel) // there when a reopening could not remove it
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := s.writeFile(rel, b); err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, "engagement "+engID+": archive", u.GitAuthor(), "")
}

// dropState deletes the file with a commit by u; none when it is not there
// (an engagement archived before there was one). The caller holds the
// engagement's lock.
func (s *Store) dropState(engID string, u config.User) error {
	rel := path.Join(engDir(engID), StateFileName)
	prev, err := s.readFile(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.root.Remove(rel); err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, "engagement "+engID+": reopen", u.GitAuthor(), "")
}

// findingState is the file's entry of a finding, with the status the pages
// show (applyState). A step with no chat row (a finding from before the
// database) is left out, never guessed.
func findingState(m finding.Meta, msgs []chat.Message, dismissed []db.Dismissal) stateFinding {
	e := stateFinding{ID: m.ID, Title: m.Title, Status: m.Status, Author: m.Author, CoAuthors: m.CoAuthorNames(), FoundBy: m.FinderNames(), SignedOff: m.ClearedBy}
	if m.Status == "complete" || m.Status == "reported" {
		e.Approved = lastStep(msgs, workflow.Approve, workflow.Complete)
	}
	if m.Withdrawn != nil {
		w := stateWithdrawal{stateStep: stateStep{By: m.Withdrawn.By}, Type: m.Withdrawn.Type, DuplicateOf: m.Withdrawn.DuplicateOf}
		if row := lastStep(msgs, workflow.Withdraw); row != nil {
			w.At = row.At
		}
		if w != (stateWithdrawal{}) {
			e.Withdrawn = &w
		}
	}
	if m.Retest != nil {
		e.Retest = &stateRetest{Of: m.Retest.Source, Result: m.Result()}
	}
	for _, d := range dismissed {
		e.Dismissed = append(e.Dismissed, stateDismissal{Rule: d.Rule, Level: d.Level, stateStep: stateStep{By: d.By, At: d.At}})
	}
	return e
}

// lastStep is the last chat row of one of the actions (nil: none).
func lastStep(msgs []chat.Message, acts ...workflow.Action) *stateStep {
	for _, m := range slices.Backward(msgs) {
		if slices.Contains(acts, workflow.Action(m.Event)) {
			return &stateStep{By: m.User, At: m.TS.UTC().Format(time.RFC3339)}
		}
	}
	return nil
}
