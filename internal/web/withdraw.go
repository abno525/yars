package web

import (
	"errors"
	"slices"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// withdrawFields are the Type and Duplicate of fields of a Withdraw form: the
// finding page's panel and the bulk bar's dialog.
type withdrawFields struct {
	Types   []option // workflow.WithdrawTypes
	Targets []option // the findings a duplicate may name
	Dup     bool     // the type picked is Duplicate: Duplicate of counts
	NoDup   bool     // a form across engagements: Duplicate cannot be picked
	Off     bool     // drawn disabled, until the dialog opens (the bulk bar)
}

// wfWithdrawn is the banner of a withdrawn finding: who, as what and why.
type wfWithdrawn struct {
	By, Reason, Label string
	Dup, DupURL       string // the finding a duplicate repeats; no URL when it is gone
}

// withdrawFieldsFor are the fields of a Withdraw form in eng, whose
// duplicates may name any finding but except (withdrawTargets). A list that
// cannot be read is logged and empty: the bar is not held up by it.
func (s *Server) withdrawFieldsFor(eng, except string) *withdrawFields {
	f := &withdrawFields{Types: withdrawTypes()}
	var err error
	if f.Targets, err = s.withdrawTargets(eng, except); err != nil {
		s.log().Error("withdraw form: the findings are not read", "eng", eng, "finding", except, "err", err)
	}
	return f
}

// withdrawTypes are the types as a form lists them.
func withdrawTypes() []option {
	var out []option
	for _, t := range workflow.WithdrawTypes {
		out = append(out, option{Value: t, Label: workflow.WithdrawLabel(t)})
	}
	return out
}

// addWithdraw gives the bar its Withdraw dialog when opts, its menu, has the
// entry: with the findings of eng, or without duplicates on a bar across
// engagements.
func (s *Server) addWithdraw(b *bulkBar, eng string, opts []workflow.BulkOption) {
	if !slices.ContainsFunc(opts, func(o workflow.BulkOption) bool { return o.Action == workflow.Withdraw }) {
		return
	}
	if b.Cross {
		b.Withdraw = &withdrawFields{Types: withdrawTypes(), NoDup: true}
	} else {
		b.Withdraw = s.withdrawFieldsFor(eng, "")
	}
	b.Withdraw.Off = true
}

// withdrawTargets are eng's findings that are not withdrawn, without except
// (an ID; "" leaves none out), in ID order. The value is the folder.
func (s *Server) withdrawTargets(eng, except string) ([]option, error) {
	rows, err := s.Index.Rows(index.Query{EngID: eng})
	if err != nil {
		return nil, err
	}
	var out []option
	for _, r := range rows {
		if r.ID != except {
			out = append(out, option{Value: r.Dir, Label: r.ID + " · " + r.Title})
		}
	}
	return out, nil
}

// pick selects the type and the other finding of a form that was refused. One
// that is not offered (withdrawn meanwhile) stays unpicked.
func (f *withdrawFields) pick(typ, dup string) {
	f.Dup = typ == workflow.Duplicate
	for i := range f.Types {
		f.Types[i].On = f.Types[i].Value == typ
	}
	for i := range f.Targets {
		f.Targets[i].On = f.Dup && f.Targets[i].Value == dup
	}
}

// offered is typ and dup as a refused form is given back: a type there is,
// and a target that can be a folder; "" for anything else.
func offered(typ, dup string) (string, string) {
	if !slices.Contains(workflow.WithdrawTypes, typ) {
		typ = ""
	}
	if !store.ValidID(dup) || len(dup) > 255 {
		dup = ""
	}
	return typ, dup
}

// withdrawnAs is the type a list row shows under its title ("" when the
// finding is not withdrawn, or was before there were types).
func withdrawnAs(m *finding.Meta) string {
	if m == nil || m.Withdrawn == nil {
		return ""
	}
	return workflow.WithdrawLabel(m.Withdrawn.Type)
}

// withdrawnView is the banner of w. The other finding is looked up by its ID,
// also a withdrawn one, which no list of the index has without asking. One that
// was moved since is linked where u can see it (atOrMoved).
func (s *Server) withdrawnView(eng string, w *finding.Withdrawal, u config.User) *wfWithdrawn {
	if w == nil {
		return nil
	}
	v := &wfWithdrawn{By: w.By, Reason: w.Reason, Label: workflow.WithdrawLabel(w.Type), Dup: w.DuplicateOf}
	if v.Dup != "" {
		if ref, ok := s.atOrMoved(eng, v.Dup, u); ok {
			v.DupURL = findingURL(ref.EngID, ref.Dir)
		}
	}
	return v
}

// atOrMoved is the finding with that ID in eng, or, when it was moved to
// another engagement, that one there. Not ok: it is gone, or u may not see it.
func (s *Server) atOrMoved(eng, id string, u config.User) (store.FindingRef, bool) {
	ref, err := s.Store.Finding(eng, id)
	if errors.Is(err, store.ErrNotFound) {
		return s.Store.MovedTo(u, eng, id)
	}
	return ref, err == nil && ref.F.Meta.ID == id && s.Store.CanSee(u, eng)
}
