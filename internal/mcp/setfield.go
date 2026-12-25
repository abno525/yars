package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// fieldBases are the per-row bases of set_field, by field name: each
// configured details row, cvss and each cvss_reason, the reviewer list, the
// co-authors, the finders, the title, the severity and a retest finding's result. An edit
// is refused only when its own row changed since it was read. A row a pushed
// file has and the configuration does not name has no base: set_field does not
// take it, and its name is the pusher's text (it is in untrusted.details).
func (s *Server) fieldBases(m finding.Meta) map[string]string {
	out := map[string]string{}
	for _, row := range s.conf().DetailsRows {
		out["details."+row] = store.RowHash(m.Details[row])
	}
	maps.Copy(out, cvssBases(store.CVSSRowHashes(m)))
	if s.flow().HasReviewers() {
		out["reviewers"] = store.ReviewersHash(m)
	}
	out["title"], out["severity"], out["co_authors"] = store.TitleHash(m), store.SeverityHash(m), store.CoAuthorsHash(m)
	out["found_by"] = store.FindersHash(m)
	// a retest finding's result: the server knows which are copies, a clone
	// takes one whose file has a result for a copy
	if m.Retest != nil || s.Store.DB() == nil && m.RetestResult != "" {
		out["retest_result"] = store.RetestResultHash(m.Result())
	}
	return out
}

// cvssBases names the CVSS row bases (store.CVSSRowHashes) by field.
func cvssBases(rows map[string]string) map[string]string {
	out := map[string]string{}
	for k, b := range rows {
		switch k {
		case store.CVSSRow:
			out["cvss"] = b
		case store.SeverityRow:
			out["severity"] = b
		default:
			out["cvss_reason."+k] = b
		}
	}
	return out
}

// rowsPrefix marks a base that carries the per-row bases of a group of
// fields (read_finding's details_base and cvss_base): an assistant that
// sends the same one with each edit is checked per row.
const rowsPrefix = "rows."

// rowsToken packs the bases of the fields with prefix pre.
func rowsToken(bases map[string]string, pre ...string) string {
	sub := map[string]string{}
	for k, v := range bases {
		for _, p := range pre {
			if strings.HasPrefix(k, p) {
				sub[k] = v
			}
		}
	}
	b, _ := json.Marshal(sub)
	return rowsPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// rowsOf reads a rows token: its bases by field name; nil for a plain base,
// or a token that cannot be read.
func rowsOf(base string) map[string]string {
	tok, ok := strings.CutPrefix(base, rowsPrefix)
	if !ok {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	var m map[string]string
	if err != nil || json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// rowBase is the base of field in base: its entry when base is a rows
// token (none: "", unchecked), else base itself; table reports a plain
// base, which may also be the whole table's.
func rowBase(base, field string) (row string, table bool) {
	m := rowsOf(base)
	if m == nil {
		return base, base != "" // an unreadable token: refused as a stale base
	}
	if b, ok := m[field]; ok {
		return b, false
	}
	return store.RowHash(""), false // not there when it was read: empty
}

// cvssChange is the change of one CVSS row (key: store.CVSSRow or a
// metric) checked against base: a rows token's entry for field, or a plain
// base (the row's own, or the whole cvss_base).
func cvssChange(base, field, key string, vector *string, reasons map[string]string) store.CVSSChange {
	ch := store.CVSSChange{Vector: vector, Reasons: reasons}
	rb, table := rowBase(base, field)
	ch.Bases = map[string]string{key: rb}
	if table {
		ch.Table = base
	}
	return ch
}

func setField(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if err := a.need("field"); err != nil {
		return "", err
	}
	field, value, base := a.str("field"), a.str("value"), a.str("base")
	st, eng, dir := s.Store, ref.EngID, ref.Dir
	// own: the base of a field that is one value (title, severity, reviewers,
	// co_authors, found_by, retest_result), its field_bases entry. A group's token (details_base,
	// cvss_base, sent with every edit) holds no entry for these: not checked.
	// The token a cvss edit answers holds the severity's.
	own := base
	if strings.HasPrefix(base, rowsPrefix) {
		own = rowsOf(base)[field]
	}
	reason := strings.TrimSpace(a.str("reason"))
	if reason != "" && field != "severity" {
		return "", invalid("reason goes with the field severity only")
	}
	switch {
	case field == "title":
		var nb string
		if nb, err = st.UpdateTitleFrom(eng, dir, value, own, u); err == nil {
			return okBase("set title", nb)
		}
	case field == "severity":
		if _, perr := cvss.Parse(ref.F.Meta.CVSS); perr == nil {
			// over the vector's rating, with a reason, or the rating itself
			ch := store.CVSSChange{Severity: &value, SeverityReason: reason}
			if own != "" {
				ch.Bases = map[string]string{store.SeverityRow: own}
			}
			nb, err := st.UpdateCVSSRows(eng, dir, ch, u)
			if err != nil {
				return "", err
			}
			return okBase("set severity", nb[store.SeverityRow])
		}
		if reason != "" {
			return "", invalid("a reason needs a CVSS vector")
		}
		if err = st.UpdateSeverity(eng, dir, value, own, u); err == nil {
			return okBase("set severity", store.SeverityHash(finding.Meta{Severity: value}))
		}
	case field == "cvss":
		// base: this row's field_bases entry, or the whole cvss_base
		var nb map[string]string
		nb, err = st.UpdateCVSSRows(eng, dir, cvssChange(base, field, store.CVSSRow, &value, nil), u)
		if err == nil {
			// a reason's base covers its metric's value, and the severity
			// follows the vector: its edit changes them, so the answer
			// carries every CVSS row's base and the severity's
			msg := "set cvss"
			if v, perr := cvss.Parse(value); perr == nil && cvss.Version(value) == "3.0" {
				// taken as a 3.1 vector and written as one: said, not silent
				msg += "; the CVSS:3.0 vector is stored as " + v.String()
			}
			return okBase(msg, rowsToken(cvssBases(nb), "cvss", "severity"))
		}
	case strings.HasPrefix(field, "cvss_reason."):
		key := strings.ToUpper(strings.TrimPrefix(field, "cvss_reason."))
		v, perr := cvss.Parse(ref.F.Meta.CVSS)
		if perr != nil {
			return "", invalid("set a CVSS vector first")
		}
		if _, ok := cvss.MetricOf(v.Version(), key); !ok {
			var keys []string
			for _, m := range v.Metrics() {
				keys = append(keys, m.Key)
			}
			return "", invalid("%s is not a CVSS %s base metric (%s)", key, v.Version(), strings.Join(keys, ", "))
		}
		// the vector is read inside the change: never written back stale
		var nb map[string]string
		nb, err = st.UpdateCVSSRows(eng, dir, cvssChange(base, "cvss_reason."+key, key, nil, map[string]string{key: value}), u)
		if err == nil {
			return okBase("set cvss_reason."+key, nb[key])
		}
	case strings.HasPrefix(field, "details."):
		row := strings.TrimPrefix(field, "details.")
		if rows := s.conf().DetailsRows; !slices.Contains(rows, row) {
			return "", invalid("unknown details row %q; rows: %s", row, strings.Join(rows, ", "))
		}
		// base: this row's field_bases entry, or the whole details_base
		var nb map[string]string
		if rb, table := rowBase(base, field); table {
			nb, err = st.UpdateDetailsBase(eng, dir, map[string]string{row: value}, base, u)
		} else {
			nb, err = st.UpdateDetailsRows(eng, dir, map[string]string{row: value}, map[string]string{row: rb}, u)
		}
		if err == nil {
			return okBase("set "+field, nb[row])
		}
	case field == "co_authors" || field == "found_by":
		names := usernames(value)
		set, nb := st.SetCoAuthors, store.CoAuthorsHash(finding.Meta{CoAuthors: names})
		if field == "found_by" {
			set, nb = st.SetFinders, store.FindersHash(finding.Meta{FoundBy: names})
		}
		if err = set(eng, dir, own, names, u); err == nil {
			return okBase("set "+field, nb)
		}
		err = namesRefused(err)
	case field == "reviewers":
		// base: field_bases.reviewers. The value replaces the list, so a list
		// changed since it was read is refused.
		err = namesRefused(st.SetReviewersFrom(eng, dir, own, usernames(value), u))
	case field == "retest_result":
		if err = st.SetRetestResultBase(eng, dir, own, value, u); err == nil {
			return okBase("set retest_result", store.RetestResultHash(value))
		}
	case field == "assets":
		var list []finding.Asset
		if jerr := json.Unmarshal([]byte(value), &list); jerr != nil {
			return "", invalid("assets must be a JSON list of {host, url, port, note, result}: %v", jerr)
		}
		err = st.UpdateAssets(eng, dir, list, base, u)
	case field == "references":
		var items []*string
		if jerr := json.Unmarshal([]byte(value), &items); jerr != nil {
			return "", invalid("references must be a JSON list of IDs: %v", jerr)
		} else if items == nil || slices.Contains(items, nil) { // null clears nothing, nor does one in the list
			return "", invalid("references must be a JSON list of IDs, [] to clear")
		}
		list := make([]string, len(items))
		for i, x := range items {
			list[i] = *x
		}
		clean, err := store.CleanReferences(list)
		if err != nil {
			return "", err
		}
		if err := st.UpdateReferences(eng, dir, list, base, u); err != nil {
			return "", err
		}
		return okBase("set references", store.ReferencesHash(finding.Meta{References: finding.NewReferences(clean...)}))
	case field == "status":
		return "", invalid("use the transition tool to change the status")
	default:
		return "", invalid("unknown field %q", field)
	}
	if err != nil {
		return "", err
	}
	return okMsg("set " + field)
}

// usernames are the names of a comma-separated list, without the empty ones.
func usernames(value string) []string {
	var names []string
	for _, n := range strings.Split(value, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	return names
}

// okBase answers an edit that gives the new base of what it wrote: the
// sentence of before ("set cvss; new base …") and the base on its own.
func okBase(what, base string) (string, error) {
	return ok(struct {
		Message string `json:"message"`
		Base    string `json:"base"`
	}{what + "; new base " + base, base})
}
