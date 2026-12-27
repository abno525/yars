package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// what create_finding does, as both workflows word it; what else goes into the
// call is between them
const (
	createWhat = "Create a new draft finding in an engagement, empty or from a template (its sections, severity, CVSS, details and references). "
	createRest = " Each is checked as set_field and update_section check it, and goes over what the template has; when one is refused, nothing is made. An empty argument counts as left out. " +
		"The template's placeholders are filled once: {{host}} and {{url}} from host and url, which are the finding's first affected asset too, {{client}}, {{engagement}} and {{title}} from the engagement and the title. In your own texts they are not filled. One without a value stays in the text and must be replaced there before the finding can go on from draft (allowed_actions of read_finding names it). Pass idempotency_key so that a retry after a lost answer makes no second finding."
)

var createTool = tool{name: "create_finding", action: "create", keyed: true,
	desc:     createWhat + "Put all you know into this one call, it makes one commit: severity, cvss, details, sections, assets, references and reviewers." + createRest,
	required: []param{pEng, {"title", "finding title"}},
	optional: []param{{"template", "template slug from list_templates"},
		{"host", "affected host, for {{host}} (with template only)"}, {"url", "affected URL with its scheme, for {{url}} (with template only)"},
		{"severity", "one of get_config's severities; with a CVSS vector (cvss or the template's) it follows the vector, and another one needs reason"},
		{"reason", "why severity differs from the CVSS rating; required then"},
		{"cvss", "CVSS base vector in cvss_version of get_config"},
		{"cvss_reasons", `reasons by metric as a JSON object, {"AC": "…"}; a non-standard value needs one`},
		{"details", `rows of the details table as a JSON object, {"Location": "…"}`},
		{"sections", `Markdown bodies by section as a JSON object, {"Impact": "…"}; use ### or deeper headings inside a body`},
		{"assets", `the affected assets as JSON, [{"host":"app.example","url":"https://app.example/x","port":"443","note":"…"}]; they replace the one of host and url`},
		{"references", `CWE, OWASP and CVE IDs as JSON, ["CWE-89","A03:2021"]`},
		{"reviewers", "comma-separated usernames (a token needs the action reviewers too)"},
		{"found_by", "comma-separated usernames of who found it, when that is not you alone"}, pKey},
	simple: &toolText{desc: createWhat + "Put all you know into this one call, it makes one commit: severity, cvss, details, sections, assets and references." + createRest,
		params: map[string]string{"reviewers": "refused: the simple workflow has none"}},
	run: createFinding}

// createFinding makes a finding with all that the call has for it, in one
// commit. What set_field and update_section take one by one goes through the
// same parts of the store here.
func createFinding(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("engagement", "title"); err != nil {
		return "", err
	}
	eng := a.str("engagement")
	n := store.NewFinding{Title: a.str("title"), Template: a.str("template"), Fill: store.TemplateFill{Host: a.str("host"), URL: a.str("url")},
		Finders: usernames(a.str("found_by")), Reviewers: usernames(a.str("reviewers"))}
	if n.Template == "" && n.Fill != (store.TemplateFill{}) {
		return "", refuse("invalid", "host and url need template")
	}
	var err error
	if n.Parts, err = s.partsOf(a); err != nil {
		return "", err
	}
	ref, err := s.Store.CreateFindingWith(eng, n, u)
	out := struct {
		ID      string `json:"id"`
		Dir     string `json:"dir"`
		Message string `json:"message,omitempty"`
	}{Dir: ref.Dir, Message: storedAs(a.str("cvss"))}
	if ref.F != nil {
		// it is made: a refusal now would have the caller make it again
		out.ID = ref.F.Meta.ID
		if err != nil {
			s.log().Error("mcp: a new finding has no reviewers", "req", logs.ReqID(ctx), "tool", "create_finding", "user", u.Username,
				"eng", eng, "finding", out.ID, "err", err)
			out.Message = strings.TrimPrefix(out.Message+"; made without its reviewers: "+wording(namesRefused(err)), "; ")
		}
		return ok(out)
	}
	var sec *store.SectionError
	if errors.As(err, &sec) && !s.ownSection(sec.Name) { // a heading written by hand
		return "", refusal{"invalid", store.ErrInvalidBody.Error() + ": " + sec.Err.Error(), sec.Name}
	}
	if n.Template != "" && errors.Is(err, store.ErrNotFound) {
		if _, eerr := s.Store.Engagement(eng); eerr == nil {
			return "", refuse("not_found", fmt.Sprintf("unknown template %q; see list_templates", n.Template))
		}
	}
	return "", namesRefused(err)
}

// partsOf are the parts of a finding that create_finding's arguments have, in
// the order of the file.
func (s *Server) partsOf(a args) ([]store.Part, error) {
	var parts []store.Part
	has := func(name string) bool { return strings.TrimSpace(a.str(name)) != "" }
	reason := strings.TrimSpace(a.str("reason"))
	if reason != "" && !has("severity") {
		return nil, invalid("reason goes with severity only")
	}
	severity := a.str("severity")
	switch {
	case has("cvss") || has("cvss_reasons"):
		ch := store.CVSSChange{SeverityReason: reason, Reasons: map[string]string{}}
		if has("cvss") {
			v := a.str("cvss")
			ch.Vector = &v
		}
		if has("severity") {
			ch.Severity = &severity
		}
		if has("cvss_reasons") {
			m, err := jsonTexts("cvss_reasons", a.str("cvss_reasons"))
			if err != nil {
				return nil, err
			}
			for k, v := range m {
				metric := strings.ToUpper(k)
				if _, twice := ch.Reasons[metric]; twice { // ac and AC
					return nil, namedTwice("cvss_reasons", metric)
				}
				ch.Reasons[metric] = v
			}
		}
		parts = append(parts, ch)
	case has("severity"):
		parts = append(parts, store.SeverityEdit{Severity: severity, Reason: reason})
	}
	if has("details") {
		m, err := jsonTexts("details", a.str("details"))
		if err != nil {
			return nil, err
		}
		for _, row := range slices.Sorted(maps.Keys(m)) {
			if err := s.knownRow(row); err != nil {
				return nil, err
			}
		}
		parts = append(parts, store.DetailsEdit{Values: m})
	}
	if has("assets") {
		list, err := jsonAssets(a.str("assets"))
		if err != nil {
			return nil, err
		}
		parts = append(parts, store.AssetsEdit{Rows: list})
	}
	if has("references") {
		list, err := jsonIDs(a.str("references"))
		if err != nil {
			return nil, err
		}
		parts = append(parts, store.ReferencesEdit{Rows: list})
	}
	if has("sections") {
		m, err := jsonTexts("sections", a.str("sections"))
		if err != nil {
			return nil, err
		}
		var file []finding.Section
		if t, err := s.Store.Template(a.str("template")); err == nil { // else the store refuses it, or there is none
			file = t.F.Sections
		}
		// one that the template does not have goes to the end of the file, so
		// they come in the configured order, headings written by hand last
		own := s.conf().Sections
		place := func(name string) int {
			if i := slices.Index(own, name); i >= 0 {
				return i
			}
			return len(own)
		}
		names := slices.Sorted(maps.Keys(m))
		slices.SortStableFunc(names, func(x, y string) int { return place(x) - place(y) })
		for _, name := range names {
			if err := s.knownSection(name, file); err != nil {
				return nil, err
			}
			parts = append(parts, store.SectionEdit{Name: name, Body: m[name]})
		}
	}
	return parts, nil
}

// knownSection refuses name unless it is a configured section or one of file,
// the sections the finding or its template has: the website's rule too.
func (s *Server) knownSection(name string, file []finding.Section) error {
	own := s.conf().Sections
	var theirs []string // headings written by hand
	for _, sct := range file {
		if !slices.Contains(own, sct.Name) && !slices.Contains(theirs, sct.Name) {
			theirs = append(theirs, sct.Name)
		}
	}
	if slices.Contains(own, name) || slices.Contains(theirs, name) {
		return nil
	}
	return refusal{"invalid", fmt.Sprintf("unknown section %q; valid sections: %s", name, strings.Join(own, ", ")), strings.Join(theirs, "\n")}
}

// knownRow refuses a details row that is not configured.
func (s *Server) knownRow(row string) error {
	if rows := s.conf().DetailsRows; !slices.Contains(rows, row) {
		return invalid("unknown details row %q; rows: %s", row, strings.Join(rows, ", "))
	}
	return nil
}

// storedAs says that a CVSS:3.0 vector is taken as a 3.1 one and written as
// one: said, not silent. "" for any other.
func storedAs(vector string) string {
	if v, err := cvss.Parse(vector); err == nil && cvss.Version(vector) == "3.0" {
		return "the CVSS:3.0 vector is stored as " + v.String()
	}
	return ""
}

// jsonAssets reads value as a list of assets.
func jsonAssets(value string) ([]finding.Asset, error) {
	const members = "host, url, port, note, result"
	list, err := jsonList[finding.Asset]("assets", members, value)
	if err != nil {
		return nil, err
	}
	if list == nil { // null clears nothing
		return nil, invalid("assets must be a JSON list of {%s}, [] to clear", members)
	}
	for i, a := range list {
		// the store passes over an empty row, as the website's form has them:
		// here [{}] would clear the list
		if strings.TrimSpace(a.Host) == "" && strings.TrimSpace(a.URL) == "" {
			return nil, invalid("asset %d: a host or URL is required", i+1)
		}
	}
	return list, nil
}

// jsonIDs reads value as the list of references.
func jsonIDs(value string) ([]string, error) {
	var items []*string
	if err := json.Unmarshal([]byte(value), &items); err != nil {
		return nil, invalid("references must be a JSON list of IDs: %v", err)
	} else if items == nil || slices.Contains(items, nil) { // null clears nothing, nor does one in the list
		return nil, invalid("references must be a JSON list of IDs, [] to clear")
	}
	list := make([]string, len(items))
	for i, x := range items {
		list[i] = *x
	}
	return list, nil
}

// namedTwice refuses key, there twice in the argument name: one of its texts
// would be lost without a word.
func namedTwice(name, key string) error { return invalid("%s has %q twice", name, key) }

// jsonTexts reads value, the argument name, as a JSON object of texts, each
// name once (namedTwice).
func jsonTexts(name, value string) (map[string]string, error) {
	bad := func(why error) error {
		return invalid(`%s must be a JSON object of texts, {"name": "text"}: %v`, name, why)
	}
	dec := json.NewDecoder(strings.NewReader(value))
	if t, err := dec.Token(); err != nil {
		return nil, bad(err)
	} else if t != json.Delim('{') {
		return nil, bad(errors.New("it is no object"))
	}
	out := map[string]string{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, bad(err)
		}
		key, _ := t.(string) // a member's name is one, or the decoder refused it
		var text *string
		if err := dec.Decode(&text); err != nil {
			return nil, bad(err)
		}
		if text == nil {
			return nil, bad(fmt.Errorf("%q is null", key))
		}
		if _, twice := out[key]; twice {
			return nil, namedTwice(name, key)
		}
		out[key] = *text
	}
	if _, err := dec.Token(); err != nil {
		return nil, bad(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, bad(errors.New("something follows it"))
	}
	return out, nil
}
