package policy

import (
	"testing"

	"github.com/abno525/yars/internal/db"
)

// A data destination is a director's to push, with or without the admin flag:
// it sends nothing anywhere. A push of one the server would not load names what
// is wrong.
func TestPushDataExporterDirector(t *testing.T) {
	const file = ".yars/exporters/sarif.yaml"
	good := put(file, "name: SARIF\ntype: data\nformat: sarif\n")
	f := newFx(t).on("")
	if ps := f.push("dan", good); len(ps) != 0 {
		t.Errorf("a director's data destination refused: %v", ps)
	}
	f.reclone()
	if ps := f.push("dan", put(file, "name: SARIF\ntype: data\nformat: xml\n")); !has(ps, file+": ") || !has(ps, `unknown data format "xml"`) {
		t.Errorf("an unknown format: %v", ps)
	}
	f.reclone()
	if ps := f.push("alice", good); !has(ps, "only a director can change .yars") {
		t.Errorf("a pentester's: %v", ps)
	}
	f.reclone()
	f.c.Token = &db.TokenInfo{Scopes: []string{"create"}}
	if ps := f.push("dan", good); !has(ps, "this token cannot change the settings") {
		t.Errorf("with a token that only creates: %v", ps)
	}
}
