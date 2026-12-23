package policy

import (
	"reflect"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// templateKeys checks the keys that name the template and the version a
// finding came from, where the push changes them: of is the server's file
// (nil: a new finding, or one that could not be read). A commit the main
// repository does not have is no problem here: a push to an engagement cannot
// ask it, and such a version reads as gone.
func templateKeys(nf, of *finding.Finding) []string {
	tpl, commit := nf.Meta.Extra[store.TemplateKey], nf.Meta.Extra[store.TemplateCommitKey]
	const needs = "template_commit needs template"
	if of == nil {
		var ps []string
		if slug, _ := tpl.(string); tpl != nil && !store.ValidSlug(slug) {
			ps = append(ps, "template must be a template name")
		}
		if id, _ := commit.(string); commit != nil && !gitrepo.IsCommitID(id) {
			ps = append(ps, "template_commit must be a full commit id")
		}
		if commit != nil && tpl == nil {
			ps = append(ps, needs)
		}
		return ps
	}
	was := of.Meta.Extra
	// the values can be lists and maps, which == does not take
	changed := func(v any, key string) bool { return v != nil && !reflect.DeepEqual(v, was[key]) }
	if changed(tpl, store.TemplateKey) || changed(commit, store.TemplateCommitKey) {
		return []string{"template and template_commit are set when the finding is made; keep them or remove them"}
	}
	if commit != nil && tpl == nil && was[store.TemplateKey] != nil {
		return []string{needs}
	}
	return nil
}
