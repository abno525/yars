package mcp

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// moveWhat is what move_finding does, as both workflows word it.
const moveWhat = "Move a finding to another engagement, one written in the wrong place for example. Its text, attachments (evidence too) and chat threads go along; there it is a draft with a new ID, and here it is deleted and its ID is used up. Check runs, dismissals and issued reports stay behind. The text is not changed: look for names of the old client and engagement in it afterwards. The authors who are not on the other engagement's team are named and the move is refused, unless add_team is true. The answer has engagement, id and dir of the finding as it is now."

func moveFinding(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("engagement", "finding", "to"); err != nil {
		return "", err
	}
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	eng, dir, to := a.str("engagement"), a.str("finding"), strings.TrimSpace(a.str("to"))
	addTeam, _ := a["add_team"].(bool)
	tk, limited := tokenFrom(ctx)
	limited = limited && tk.Restricted()
	// the gate asked for the finding's engagement only
	if limited && !tk.AllowsEng(to) {
		return "", refuse("not_allowed", "not allowed: this token is not valid for engagement "+to)
	}
	// it waits for a push to end and can copy the evidence
	defer longWait(ctx)()
	id := normalID(dir)
	// who may not move learns nothing else: the store refuses them below
	if workflow.AtLeast(u, "director") && workflow.AtLeast(s.Store.In(u, to), "director") {
		open, waits, err := s.Store.OpenMove(eng, id)
		switch {
		case err != nil:
			return "", err
		case waits: // its folder may be gone; its team is settled
			if open.ToEng != to && limited && !tk.AllowsEng(open.ToEng) {
				return "", refuse("conflict", "the move of "+open.FromFid+" is not finished; finish it on the website")
			}
			dir, id = open.FromDir, open.FromFid
		default:
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			dir, id = ref.Dir, ref.F.Meta.ID
			// a retest is named to who can see it: with a limited token to nobody
			sees := u
			if limited {
				sees = config.User{}
			}
			if err := s.Store.MoveBlock(ref, sees); err != nil {
				return "", err
			}
			missing, err := s.Store.MoveInto(ref, to)
			if err != nil {
				return "", err
			}
			if len(missing) > 0 && !addTeam {
				slices.Sort(missing)
				return "", refuse("not_allowed", strings.Join(missing, ", ")+": not on the team of "+to+"; add_team puts them on it")
			}
		}
	}
	ref, err := s.Store.MoveFinding(eng, dir, to, addTeam, u)
	if err != nil {
		return "", moveRefusal(err)
	}
	now := ref.F.Meta.ID
	return ok(struct {
		Engagement string `json:"engagement"`
		ID         string `json:"id"`
		Dir        string `json:"dir"`
		Message    string `json:"message"`
	}{ref.EngID, now, ref.Dir, "moved " + id + " to " + ref.EngID + "; it is " + now + " there"})
}

// moveRefusal is err for an agent: a move that is not finished is a conflict
// in the store's words, but for the website's button and page.
func moveRefusal(err error) error {
	var d *workflow.Denied
	if !errors.Is(err, store.ErrConflict) || !errors.As(err, &d) {
		return err
	}
	return refuse("conflict", strings.NewReplacer("press Move again", "call move_finding again", "reload the page", "list the findings again").Replace(d.Reason))
}
