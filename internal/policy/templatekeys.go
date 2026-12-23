package policy

import (
	"reflect"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// templateKeys checks the keys that name the template and the version a
// finding came from, and the values it was filled with, where the push
// changes them: of is the server's file (nil: a new finding, or one that could
// not be read). A commit the main repository does not have is no problem here:
// a push to an engagement cannot ask it, and such a version reads as gone.
func templateKeys(nf, of *finding.Finding) []string {
	now := nf.Meta.Extra
	tpl, commit, fields := now[store.TemplateKey], now[store.TemplateCommitKey], now[store.TemplateFieldsKey]
	var ps []string
	needs := func(key string) { ps = append(ps, key+" needs template") }
	if of == nil {
		if slug, _ := tpl.(string); tpl != nil && !store.ValidSlug(slug) {
			ps = append(ps, "template must be a template name")
		}
		if id, _ := commit.(string); commit != nil && !gitrepo.IsCommitID(id) {
			ps = append(ps, "template_commit must be a full commit id")
		}
		if _, ok := store.TemplateFields(fields); fields != nil && !ok {
			ps = append(ps, "template_fields must be host, url, client, engagement or title, each with one line of at most 2000 characters")
		}
		if commit != nil && tpl == nil {
			needs(store.TemplateCommitKey)
		}
		if fields != nil && tpl == nil {
			needs(store.TemplateFieldsKey)
		}
		return ps
	}
	was := of.Meta.Extra
	for _, key := range []string{store.TemplateKey, store.TemplateCommitKey, store.TemplateFieldsKey} {
		// the values can be lists and maps, which == does not take
		if v := now[key]; v != nil && !reflect.DeepEqual(v, was[key]) {
			return []string{"template, template_commit and template_fields are set when the finding is made; keep them or remove them"}
		}
	}
	if tpl == nil && was[store.TemplateKey] != nil {
		if commit != nil {
			needs(store.TemplateCommitKey)
		}
		if fields != nil {
			needs(store.TemplateFieldsKey)
		}
	}
	return ps
}
