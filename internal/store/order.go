package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
)

// maxOrder is the most findings an order may list.
const maxOrder = 5000

// orderPath is where the order of the findings in the report lives in the
// engagement repo. No report section can take the name: theirs end in .md.
func orderPath(eng string) string { return path.Join(engDir(eng), "report", "order.yaml") }

// ParseOrder reads report/order.yaml: one YAML document with one key, findings,
// a list of finding IDs. An empty file or list is an empty order. An error is
// one line.
func ParseOrder(b []byte) ([]string, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var doc yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, nil
	} else if err != nil {
		return nil, errors.New(strings.Join(strings.Fields(err.Error()), " "))
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file is one YAML document")
	}
	top := doc.Content[0]
	if top.ShortTag() == "!!null" {
		return nil, nil
	}
	if top.Kind != yaml.MappingNode {
		return nil, errors.New("the file has one key, findings")
	}
	var list *yaml.Node
	for i := 0; i < len(top.Content); i += 2 {
		switch k := top.Content[i]; {
		case k.Value != "findings":
			return nil, fmt.Errorf("unknown key %.60q", k.Value)
		case list != nil:
			return nil, errors.New(`the key "findings" is there twice`)
		}
		list = top.Content[i+1]
	}
	switch {
	case list == nil || list.ShortTag() == "!!null":
		return nil, nil
	case list.Kind != yaml.SequenceNode:
		return nil, errors.New("findings is not a list")
	case len(list.Content) > maxOrder:
		return nil, fmt.Errorf("more than %d findings", maxOrder)
	}
	var ids []string
	seen := map[string]bool{}
	for _, n := range list.Content {
		switch {
		case n.Kind != yaml.ScalarNode:
			return nil, errors.New("findings is not a list of IDs")
		case n.ShortTag() == "!!null" || !ValidID(n.Value):
			return nil, fmt.Errorf("%.60q is no finding ID", n.Value)
		case seen[n.Value]:
			return nil, fmt.Errorf("%s is there twice", n.Value)
		}
		seen[n.Value] = true
		ids = append(ids, n.Value)
	}
	return ids, nil
}

// orderYAML is the file ParseOrder reads ids from.
func orderYAML(ids []string) ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	err := enc.Encode(struct {
		Findings []string `yaml:"findings"`
	}{ids})
	return b.Bytes(), errors.Join(err, enc.Close())
}

// OrderProblems says why next is refused as an engagement's order.yaml: it does
// not parse, or it names a finding that does not exist. An ID that prev (the
// file as it was, nil for none) has already stays: its finding may be gone
// since. A prev that does not parse has none.
func OrderProblems(prev, next []byte, exists func(id string) bool) []string {
	ids, err := ParseOrder(next)
	if err != nil {
		return []string{err.Error()}
	}
	was, _ := ParseOrder(prev)
	had := map[string]bool{}
	for _, id := range was {
		had[id] = true
	}
	var ps []string
	for _, id := range ids {
		if !had[id] && !exists(id) {
			ps = append(ps, id+" is no finding of this engagement")
		}
	}
	return ps
}

// ReportOrder is the order the team gave the findings of eng's report, nil
// without one, and the base SetReportOrder takes. The base is there too when
// the file does not parse, so it can be saved over.
func (s *Store) ReportOrder(eng string) (ids []string, base string, err error) {
	if _, err := s.Engagement(eng); err != nil {
		return nil, "", err
	}
	b, err := s.readFile(orderPath(eng))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, "", err
	}
	ids, err = ParseOrder(b)
	return ids, BodyHash(string(b)), err
}

// SetReportOrder makes ids the order of the findings in eng's report, with one
// commit as u, who is on its team or sees every engagement. No ids takes the
// file away: the report goes by severity again. base must be ReportOrder's, else
// ErrConflict. An order that is there already is no commit.
func (s *Store) SetReportOrder(eng string, ids []string, base string, u config.User) error {
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	if ok, err := s.Sees(u, eng); err != nil || !ok {
		return cmpErr(err, ErrNotFound)
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return err
	}
	rel := orderPath(eng)
	prev, err := s.readFile(rel)
	none := errors.Is(err, fs.ErrNotExist)
	if err != nil && !none {
		return err
	}
	if BodyHash(string(prev)) != base {
		return ErrConflict
	}
	const msg = "report: order of findings"
	if len(ids) == 0 {
		if none {
			return nil
		}
		if err := s.root.Remove(rel); err != nil {
			return err
		}
		return s.commit(map[string][]byte{rel: prev}, msg, u.GitAuthor(), "")
	}
	next, err := orderYAML(ids)
	if err != nil {
		return err
	}
	refs, err := s.ListFindings(eng)
	if err != nil {
		return err
	}
	exists := func(id string) bool {
		return slices.ContainsFunc(refs, func(r FindingRef) bool { return r.F.Meta.ID == id })
	}
	if ps := OrderProblems(prev, next, exists); len(ps) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidValue, strings.Join(ps, "; "))
	}
	if string(next) == string(prev) {
		return nil
	}
	if err := s.root.MkdirAll(path.Dir(rel), 0o700); err != nil {
		return err
	}
	if err := s.writeFile(rel, next); err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, msg, u.GitAuthor(), "")
}
