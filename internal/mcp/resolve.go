package mcp

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// explain turns store/workflow errors into messages for the assistant.
func explain(err error) string {
	var d *workflow.Denied
	var r refusal
	var field *store.FieldError
	switch {
	case errors.As(err, &r):
		return r.msg
	case errors.Is(err, store.ErrConflict): // a Denied too: a stale base, a race with an edit
		return "the finding changed since you read it; read_finding again and retry"
	case errors.Is(err, store.ErrBoardStale):
		return "the lead changed since you read it; read_lead again and retry"
	case errors.Is(err, store.ErrBoardLocked):
		return "not allowed: the lead is a finding now (read only)"
	case errors.As(err, &d):
		return "not allowed: " + ownReason(d)
	case errors.Is(err, store.ErrNotFound):
		return "not found"
	case errors.Is(err, store.ErrArchived):
		return "not allowed: " + store.ErrArchived.Error()
	case errors.As(err, &field) && field.Msg == "Required":
		return field.Field + ": " + field.Msg // the website says it at the field
	case errors.Is(err, store.ErrInvalidValue):
		return store.Refusal(err)
	}
	return err.Error()
}

// ownReason is d's reason in the server's own words: without the messages of
// check results, which messagesOf has.
func ownReason(d *workflow.Denied) string { return cmp.Or(d.Own, d.Reason) }

// messagesOf are the messages of the check results that d is refused for, nil
// for a refusal without one.
func messagesOf(d *workflow.Denied) *theirDetail {
	if d.Theirs == "" {
		return nil
	}
	return &theirDetail{d.Theirs}
}

var (
	findingID = regexp.MustCompile(`^F-\d+$`)
	// anyID is a finding id in any case, or its number alone ("f-7", "7")
	anyID = regexp.MustCompile(`^(?i:f-)?(\d+)$`)
	// folderNum is the number a folder name starts with (F-001-sqli: 1)
	folderNum = regexp.MustCompile(`^F-(\d+)(?:-|$)`)
)

// errAmbiguous: a finding id names more than one folder.
var errAmbiguous = errors.New("ambiguous")

// normalID turns "f-7", "F-7", "f-007" or "7" into "F-007" (at least three
// digits); other names (a folder name) are returned unchanged.
func normalID(s string) string {
	m := anyID.FindStringSubmatch(s)
	if m == nil {
		return s
	}
	n := strings.TrimLeft(m[1], "0")
	if len(n) > 9 { // no finding has such a number
		return s
	}
	k := 0
	fmt.Sscan(n, &k)
	return fmt.Sprintf("F-%03d", k)
}

// ambiguous names the folders an id could mean.
type ambiguous struct {
	id   string
	dirs []string
}

func (e ambiguous) Error() string {
	return fmt.Sprintf("%s names more than one finding folder (%s); use the folder name", e.id, strings.Join(e.dirs, ", "))
}

func (e ambiguous) Is(target error) bool { return target == errAmbiguous }

// resolve finds a finding by folder name or by ID (in any case, with or
// without its zeros). An ID names the folder called just that (as given or
// in its normal form), else every folder of that number and every finding
// whose front-matter ID it is (the index); more than one is ambiguous,
// never the first. Only the one found is read, so a finding that does not
// parse says why.
func (s *Server) resolve(eng, raw string) (store.FindingRef, error) {
	f := normalID(raw)
	if !store.ValidID(eng) || !store.ValidID(raw) || !store.ValidID(f) {
		return store.FindingRef{}, store.ErrNotFound
	}
	if !findingID.MatchString(f) {
		return s.Store.Finding(eng, f)
	}
	dirs, err := s.Store.FindingDirs(eng)
	if err != nil {
		return store.FindingRef{}, err
	}
	for _, name := range []string{raw, f} {
		if slices.Contains(dirs, name) {
			return s.Store.Finding(eng, name) // a folder called just that
		}
	}
	num := strings.TrimLeft(strings.TrimPrefix(f, "F-"), "0")
	hits := map[string]bool{}
	for _, d := range dirs {
		if m := folderNum.FindStringSubmatch(d); m != nil && strings.TrimLeft(m[1], "0") == num {
			hits[d] = true
		}
	}
	for _, d := range s.idFolders(eng, f) {
		hits[d] = true
	}
	found := slices.Sorted(maps.Keys(hits))
	switch len(found) {
	case 0:
		return store.FindingRef{}, store.ErrNotFound
	case 1:
		return s.Store.Finding(eng, found[0])
	}
	return store.FindingRef{}, ambiguous{id: f, dirs: found}
}

// idFolders are the folders of eng whose front-matter ID is f, in any form
// (the index's rows, withdrawn findings too).
func (s *Server) idFolders(eng, f string) []string {
	if s.Index == nil {
		return nil
	}
	var out []string
	for _, st := range []string{"", workflow.Withdrawn} {
		rows, err := s.Index.Rows(index.Query{EngID: eng, Status: st})
		if err != nil {
			continue
		}
		for _, r := range rows {
			if normalID(r.ID) == f {
				out = append(out, r.Dir)
			}
		}
	}
	return out
}

func (s *Server) ref(a args) (store.FindingRef, error) {
	if err := a.need("engagement", "finding"); err != nil {
		return store.FindingRef{}, err
	}
	return s.resolve(a.str("engagement"), a.str("finding"))
}
