package store

import (
	"testing"

	"github.com/abno525/yars/internal/db"
)

// The pages hear of a change once its approval is carried: one that reads the
// finding at once must not show an approved finding as in verification. It
// holds for an edit of the text and for a change of several files.
func TestPagesHearOfAChangeAfterItsApproval(t *testing.T) {
	for what, change := range map[string]func(s *Store, fd string) error{
		"text": func(s *Store, fd string) error {
			return s.UpdateSection(eng, fd, "Impact", "Changed by the director.", "", uDora)
		},
		"files": func(s *Store, fd string) error {
			_, err := s.changeFiles(eng, fd, uDora, func(ref FindingRef) (map[string][]byte, string, error) {
				ref.F.SetSection("Impact", "Changed by the director.")
				return map[string][]byte{findingPath(eng, ref.Dir): ref.F.Bytes()}, "change", nil
			})
			return err
		},
	} {
		t.Run(what, func(t *testing.T) {
			s, dir, fd := ready(t)
			putState(t, s, fd, db.State{Status: "complete", ApprovedHash: ApprovalHash(rawFile(t, dir, fd))})
			var seen []string
			s.OnChange(func(c Change) {
				if c.Kind == ChangeContent {
					ref, _, err := s.read(eng, fd, nil)
					if err != nil {
						t.Error(err)
						return
					}
					seen = append(seen, ref.F.Meta.Status)
				}
			})
			if err := change(s, fd); err != nil {
				t.Fatal(err)
			}
			if len(seen) != 1 || seen[0] != "complete" {
				t.Errorf("the pages saw %v", seen)
			}
		})
	}
}
