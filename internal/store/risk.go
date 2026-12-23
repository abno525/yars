package store

import (
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
)

// RiskName is the overall risk of an engagement as its engagement.yaml has
// it. A file from before there was a risk may hold any value there and must
// still load: a list or a map reads as "~", which is no severity.
type RiskName string

func (r *RiskName) UnmarshalYAML(n *yaml.Node) error {
	if *r = "~"; n.Kind == yaml.ScalarNode {
		*r = RiskName(n.Value)
	}
	return nil
}

// RiskProblem says why e's overall risk is refused, "" when it is not: it is
// a severity of cfg. As the brand, it is checked once it is set: a value prev
// (the engagement as it was, nil for a new one) has already stays.
func RiskProblem(cfg config.Config, prev *Engagement, e Engagement) string {
	if e.Risk == "" || prev != nil && e.Risk == prev.Risk || slices.Contains(cfg.Severities, string(e.Risk)) {
		return ""
	}
	return "risk must be one of: " + strings.Join(cfg.Severities, ", ")
}

// renameRisk renames engagement id's overall risk with the severities renames
// has (old → new), archived engagements too, as RenameReportSections. One
// commit; none where the risk is another one.
func (s *Store) renameRisk(id string, renames map[string]string, msg string, a gitrepo.Author) error {
	l := s.engLock(id)
	l.Lock()
	defer l.Unlock()
	rel := path.Join(engDir(id), "engagement.yaml")
	prev, err := s.readFile(rel)
	if err != nil {
		return err
	}
	next, err := riskRenamed(prev, renames)
	if err != nil || next == string(prev) {
		return err
	}
	if err := s.writeFile(rel, []byte(next)); err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, "engagement "+id+": "+msg, a, "")
}

// riskRenamed is the engagement.yaml b with its risk renamed; only that key's
// line changes. The name is looked up once, so two severities can swap names.
func riskRenamed(b []byte, renames map[string]string) (string, error) {
	want, err := ParseEngagement(b)
	if err != nil {
		return "", err
	}
	n, ok := renames[string(want.Risk)]
	if want.Risk == "" || !ok || n == string(want.Risk) {
		return string(b), nil
	}
	next, err := finding.SpliceKey(string(b), "risk", n)
	if err != nil {
		return "", errUnspliced
	}
	want.Risk = RiskName(n)
	if got, err := ParseEngagement([]byte(next)); err != nil || got != want {
		return "", errUnspliced
	}
	return next, nil
}
