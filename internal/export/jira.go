package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	east "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/text"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/refs"
)

func validJira(j *JiraConf) error {
	switch {
	case j == nil || j.BaseURL == "" || j.Project == "" || j.UserEnv == "" || j.TokenEnv == "":
		return errors.New("jira exporter needs jira: base_url, project, user_env and token_env")
	case !strings.HasPrefix(j.UserEnv, "JIRA_") || !strings.HasPrefix(j.TokenEnv, "JIRA_"):
		return errors.New("jira user_env/token_env must start with JIRA_ (other server secrets are off limits)")
	}
	for sev, p := range j.Priorities {
		if strings.ContainsFunc(sev+p, unicode.IsControl) || len(p) > 100 {
			return fmt.Errorf("jira priorities: the name for %q must be one line of at most 100 characters", sev)
		}
	}
	j.IssueType = issueType(j.IssueType)
	return nil
}

// issueType is a Jira destination's issue type: Bug when none is written.
func issueType(t string) string {
	if t == "" {
		return "Bug"
	}
	return t
}

// priorities maps severities to Jira's default priority names.
var priorities = map[string]string{"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"}

// priority is the Jira priority a finding of that severity is sent with
// ("" = none).
func (j *JiraConf) priority(sev string) string {
	if p, ok := j.Priorities[sev]; ok {
		return p
	}
	return priorities[sev]
}

// jira sends one issue per finding and returns their addresses. A finding's
// issue is updated when it is known (Known) or found by its label;
// otherwise a new one is made with that label. With attachments on, the files
// the text uses follow the text (jiraIssue.sync). The issue's status is read
// last (Item.Status), as the sender; in.Sent hears of the issue before both. A
// failure stops the run; issues sent before it are returned with the error, and
// so is the one whose files failed.
func (r *Runner) jira(ctx context.Context, e Exporter, in Input) (Result, error) {
	j := e.Jira
	if err := validJira(j); err != nil {
		return Result{}, err
	}
	if err := httpsOnly(j.BaseURL, "jira"); err != nil {
		return Result{}, err
	}
	l, err := r.login(in, "jira", j.BaseURL, j.UserEnv, j.TokenEnv)
	if err != nil {
		return Result{}, err
	}
	base := strings.TrimRight(j.BaseURL, "/")
	const oldSearch, newSearch = "/rest/api/2/search", "/rest/api/2/search/jql"
	search := oldSearch
	if cloudURL(j.BaseURL) { // where the old one is gone
		search = newSearch
	}
	withFiles := j.Attachments && in.Files != nil && in.Attachment != nil
	res := Result{Pushed: true}
	for _, f := range in.ordered() {
		what := "jira " + f.Meta.ID
		call := func(method, url string, body []byte) ([]byte, error) {
			return r.call(ctx, what, l, method, url, body)
		}
		var had []db.SentFile
		var want []issueFile
		if withFiles {
			// read before anything is sent: a file nobody knows of would stay
			if had, err = in.Files.List(f.Meta.ID); err != nil {
				return res, fmt.Errorf("%s: the files sent before are not read: %w", what, err)
			}
			in.jiraFile = in.issueFiles(&want)
		}
		label := jiraLabel(in.Engagement.ID, f.Meta.ID)
		fields := map[string]any{
			"summary":     f.Meta.ID + " " + f.Meta.Title,
			"description": jiraText(f, in),
		}
		if p := j.priority(sevOf(f)); p != "" {
			fields["priority"] = map[string]string{"name": p}
		}
		update, _ := json.Marshal(map[string]any{"fields": fields})
		// put updates an issue; false when it is gone
		put := func(key string) (bool, error) {
			_, err := call("PUT", base+"/rest/api/2/issue/"+url.PathEscape(key), update)
			if notFound(err) {
				return false, nil
			}
			return err == nil, err
		}
		key, action := "", ""
		if k := in.Known[f.Meta.ID]; k.ID != "" {
			ok, err := put(k.ID)
			if err != nil {
				return res, err
			}
			if ok {
				key, action = k.ID, "updated"
			}
		}
		if key == "" { // search by the label set at creation
			q := url.Values{"jql": {`project = "` + jqlQuote(j.Project) + `" AND labels = "` + label + `"`}, "fields": {"key"}, "maxResults": {"1"}}
			data, err := call("GET", base+search+"?"+q.Encode(), nil)
			if c := statusOf(err); search == oldSearch && (c == http.StatusNotFound || c == http.StatusGone) {
				search = newSearch // a Jira that has only Cloud's
				data, err = call("GET", base+search+"?"+q.Encode(), nil)
			}
			if err != nil {
				return res, err
			}
			// an answer that is not understood is no "there is none": that would
			// make a second issue
			var found struct{ Issues *[]struct{ Key string } }
			if err := json.Unmarshal(data, &found); err != nil {
				return res, fmt.Errorf("%s: the search's answer %s", what, unread(err))
			}
			if found.Issues == nil {
				return res, fmt.Errorf("%s: the search's answer has no list of issues", what)
			}
			if issues := *found.Issues; len(issues) > 0 {
				if issues[0].Key == "" {
					return res, fmt.Errorf("%s: the search found an issue and gave no key", what)
				}
				ok, err := put(issues[0].Key)
				if err != nil {
					return res, err
				}
				if ok {
					key, action = issues[0].Key, "updated"
				}
			}
		}
		if key == "" {
			fields["project"] = map[string]string{"key": j.Project}
			fields["issuetype"] = map[string]string{"name": j.IssueType}
			fields["labels"] = []string{label}
			body, _ := json.Marshal(map[string]any{"fields": fields})
			data, err := call("POST", base+"/rest/api/2/issue", body)
			if err != nil {
				return res, err
			}
			var out struct{ Key string }
			json.Unmarshal(data, &out)
			if out.Key == "" {
				return res, fmt.Errorf("%s: no issue key in the answer", what)
			}
			key, action = out.Key, "created"
		}
		it := Item{ID: f.Meta.ID, URL: base + "/browse/" + key, Remote: Remote{ID: key}, Action: action}
		res.Items = append(res.Items, it)
		if res.URL == "" {
			res.URL = it.URL
		}
		if in.Sent != nil {
			in.Sent(it)
		}
		status := &res.Items[len(res.Items)-1].Status
		if withFiles {
			s := jiraIssue{r: r, l: l, base: base + "/rest/api/2", what: what, key: key, in: in, f: f}
			err := s.sync(ctx, had, want)
			*status = s.status
			if err != nil {
				return res, err
			}
		}
		// the finding is sent, whatever comes of this; after one failure nothing
		// more is asked, so a Jira that hangs holds a send up once
		if status.Name == "" && !in.SkipStatus && !res.StatusFailed {
			*status, err = r.status(ctx, what+" status", l, base+"/rest/api/2", key)
			res.StatusFailed = err != nil && !errors.Is(err, ErrNoStatus)
		}
	}
	return res, nil
}

var labelUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// jiraLabel marks the issue of one finding of one engagement (Jira labels
// take no spaces).
func jiraLabel(eng, id string) string {
	return labelUnsafe.ReplaceAllString("yars-"+eng+"-"+id, "-")
}

func jqlQuote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

// jiraText is a finding in Jira's wiki markup: the summary table, the
// CVSS explanations and every section. Every value and name is escaped as
// the sections' text is (jiraEsc): it is the team's text, sent with the
// author's or the server's key. A list of assets that is too long for Jira is
// cut (jiraFit).
func jiraText(f *finding.Finding, in Input) string {
	var b strings.Builder
	var att jiraFiles
	if in.jiraFile != nil {
		att = func(rel string, image bool) (string, bool) { return in.jiraFile(f, rel, image) }
	}
	// the rows of the table: those before the assets, the assets, those after
	var before, assets, after []string
	for _, r := range summary(f, in.Cfg, nil) { // an issue is the team's, in English
		label, value := jiraCell(r.Label), jiraCell(r.Value)
		if r.Key == wRef {
			label, value = r.Ref.Kind, jiraRef(r.Ref) // each row says its kind
		}
		line := fmt.Sprintf("||%s|%s|\n", label, value)
		switch {
		case r.Key == wAssets || r.Key == wRetestAssets:
			assets = append(assets, line)
		case assets == nil:
			before = append(before, line)
		default:
			after = append(after, line)
		}
	}
	if rs := reasons(f, in.Cfg, nil); len(rs) > 0 {
		b.WriteString("\nh2. CVSS explanation\n\n||Metric||Value||Explanation||\n")
		for _, r := range rs {
			fmt.Fprintf(&b, "|%s|%s|%s|\n", jiraCell(r[0]), jiraCell(r[1]), jiraCell(r[2]))
		}
	}
	for _, s := range sectionsOf(f, in) {
		body := strings.Trim(s.Body, "\n")
		if strings.TrimSpace(body) == "" {
			continue
		}
		fmt.Fprintf(&b, "\nh2. %s\n\n%s\n", jiraEsc(s.Name), jiraMarkup(body, shownFiles(body, att)))
	}
	head, rest := strings.Join(before, ""), strings.Join(after, "")+b.String()
	return head + jiraFit(assets, jiraMax-jiraLen(head)-jiraLen(rest)) + rest
}

// jiraMax is how many characters Jira takes for a description, unless its admin
// changed that: a longer one is refused.
const jiraMax = 32767

// jiraLen is how many characters Jira counts in s.
func jiraLen(s string) int { return len(utf16.Encode([]rune(s))) }

// jiraFit is the rows of the assets in at most room characters. Where they are
// more, the last row counts those left out: +120.
func jiraFit(rows []string, room int) string {
	if all := strings.Join(rows, ""); jiraLen(all) <= room {
		return all
	}
	more := func(n int) string { return fmt.Sprintf("|| |+%d|\n", n) }
	room -= jiraLen(more(len(rows)))
	var b strings.Builder
	for i, r := range rows {
		if room -= jiraLen(r); room >= 0 {
			b.WriteString(r)
			continue
		}
		if i == 0 { // the row that names them all
			label, _, _ := strings.Cut(strings.TrimPrefix(r, "||"), "|")
			return "||" + label + strings.TrimPrefix(more(len(rows)), "|| ")
		}
		b.WriteString(more(len(rows) - i))
		break
	}
	return b.String()
}

var (
	mdHeading = regexp.MustCompile(`^(#{1,6})\s+(.*)$`)
	mdBullet  = regexp.MustCompile(`^(\s*)[-*+]\s+(.*)$`)
	mdNumber  = regexp.MustCompile(`^(\s*)\d+[.)]\s+(.*)$`)
	mdImage   = regexp.MustCompile(`!\[([^\]]*)\]\(([^)]*)\)`)
	mdLink    = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
	mdBold    = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	mdCode    = regexp.MustCompile("`([^`]+)`")
	// a link to a file of the finding (attachmentRef); its text may hold
	// brackets, as a picture in it does
	mdAttachment = regexp.MustCompile(`\[((?:[^\[\]]|\[[^\[\]]*\])+)\]\(attachments/([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s+"[^"]*")?\)`)
)

// zwsp is a zero-width space: it parts two characters Jira would read
// together, and shows as nothing.
const zwsp = string(rune(0x200b))

// jiraBraces escapes the braces of text: Jira reads {name} as a macro
// ({color}, {panel}, {html} where the instance allows it). A backslash that
// stands before a brace is parted from the escape, or the two backslashes
// would read as a line break and leave the brace as it was.
var jiraBraces = strings.NewReplacer(`\{`, `\`+zwsp+`\{`, `\}`, `\`+zwsp+`\}`, "{", `\{`, "}", `\}`)

// jiraEsc is s with no brace Jira reads as a macro's.
func jiraEsc(s string) string { return jiraBraces.Replace(s) }

// jiraCell is s as the text of one table cell.
func jiraCell(s string) string {
	s = strings.ReplaceAll(jiraEsc(strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")), "|", "\\|")
	if s == "" {
		return " " // "||" would start a header cell
	}
	return s
}

// jiraRef is a reference as a table cell: its ID, which leads to its page, and
// its name. A backslash of the name is parted from what follows it, or it would
// read as an escape or, with a second one, as a line break.
func jiraRef(r refs.Ref) string {
	out := r.ID
	if r.URL != "" {
		out = "[" + r.ID + "|" + r.URL + "]"
	}
	if r.Name != "" {
		out += " " + jiraCell(strings.ReplaceAll(r.Name, `\`, `\`+zwsp))
	}
	return out
}

// jiraHeld is what stands for a piece that is done in jiraInline, inline code
// for example: its number between zero bytes, which the text itself cannot
// have there.
var jiraHeld = regexp.MustCompile(`\x00(\d+)\x00`)

// jiraFiles gives the name in the issue of a file the text uses
// ("attachments/<file>"); image is true for a picture, false for a link. ok is
// false for one the issue does not get.
type jiraFiles func(rel string, image bool) (name string, ok bool)

// jiraInline is one line (or table cell) of Markdown text in Jira's markup:
// braces escaped first, also inside inline code, then links and bold. What
// looks like one in inline code is the code's text, a payload for example:
// the code is held back meanwhile. A picture and a link to an attached file
// lead to the issue's own file, when att (nil: none) has one. Of any other
// picture the text stays, and another link to a file reads as its name, as in
// the documents (linkNames).
func jiraInline(s string, att jiraFiles) string {
	s = jiraEsc(strings.ReplaceAll(s, "\x00", string(unicode.ReplacementChar))) // as Markdown reads a zero byte
	var held []string
	hold := func(s string) string {
		held = append(held, s)
		return fmt.Sprintf("\x00%d\x00", len(held)-1)
	}
	putBack := func(s string) string {
		return jiraHeld.ReplaceAllStringFunc(s, func(m string) string {
			i, _ := strconv.Atoi(strings.Trim(m, "\x00"))
			return held[i]
		})
	}
	s = mdCode.ReplaceAllStringFunc(s, func(m string) string { return hold("{{" + strings.Trim(m, "`") + "}}") })
	s = mdImage.ReplaceAllStringFunc(s, func(m string) string {
		sub := mdImage.FindStringSubmatch(m)
		if at := strings.Fields(sub[2]); att != nil && len(at) > 0 && attachmentRef.MatchString(at[0]) { // a title may follow
			if name, ok := att(at[0], true); ok {
				return hold("!" + name + "!")
			}
		}
		return "[image: " + sub[1] + "]"
	})
	s = mdAttachment.ReplaceAllStringFunc(s, func(m string) string {
		sub := mdAttachment.FindStringSubmatch(m)
		name := "{{" + sub[2] + "}}"
		own := sub[1] == sub[2] || putBack(sub[1]) == name // the text is the file's name
		if att != nil {
			if file, ok := att("attachments/"+sub[2], false); ok {
				if own {
					return hold("[^" + file + "]")
				}
				text := putBack(mdBold.ReplaceAllString(sub[1], "*$1*"))
				if strings.ContainsAny(text, "[]|") { // Jira would end the text there
					return sub[1] + " (" + hold("[^"+file+"]") + ")"
				}
				return hold("[" + text + "|^" + file + "]")
			}
		}
		if own {
			return name
		}
		return sub[1] + " (" + name + ")"
	})
	s = mdLink.ReplaceAllString(s, "[$1|$2]")
	s = mdBold.ReplaceAllString(s, "*$1*")
	return putBack(s)
}

// jiraLangs maps the first word after a code fence to the language Jira's
// {code} macro knows it as. A word that is not here names no language: Jira
// shows an error for one it does not know, and the word is the writer's.
var jiraLangs = map[string]string{
	"java": "java", "javascript": "javascript", "js": "javascript", "json": "json", "xml": "xml", "html": "html",
	"sql": "sql", "python": "python", "py": "python", "bash": "bash", "sh": "bash", "shell": "bash",
	"go": "go", "golang": "go", "c": "c", "c++": "c++", "cpp": "c++", "c#": "c#", "cs": "c#", "csharp": "c#",
	"css": "css", "php": "php", "ruby": "ruby", "rb": "ruby", "perl": "perl", "pl": "perl", "yaml": "yaml", "yml": "yaml",
}

var noformatToken = regexp.MustCompile(`(?i)\{(noformat)`)

// jiraBlock is a fenced code block in Jira's markup. Nothing is escaped
// inside {code}, and a line {code} there would end the block and leave the
// rest as live markup: such a block is written as {noformat}, and when it
// holds that word too, its {noformat is parted by a zero-width space.
func jiraBlock(info string, body []string) []string {
	open, end := "{code}", "{code}"
	if w := strings.Fields(strings.ToLower(info)); len(w) > 0 && jiraLangs[w[0]] != "" {
		open = "{code:" + jiraLangs[w[0]] + "}"
	}
	if text := strings.ToLower(strings.Join(body, "\n")); strings.Contains(text, "{code") {
		open, end = "{noformat}", "{noformat}"
		if strings.Contains(text, "{noformat") {
			body = slices.Clone(body)
			for i, l := range body {
				body[i] = noformatToken.ReplaceAllString(l, "{"+zwsp+"$1")
			}
		}
	}
	return append(append([]string{open}, body...), end)
}

// fence reads a line that opens or closes a fenced code block: its
// character, how many of them, and what follows them.
func fence(line string) (c byte, n int, info string, ok bool) {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "```") && !strings.HasPrefix(t, "~~~") {
		return 0, 0, "", false
	}
	c = t[0]
	for n < len(t) && t[n] == c {
		n++
	}
	return c, n, strings.TrimSpace(t[n:]), true
}

// jiraTableMD reads tables as the pages' renderer does (GFM tables).
var jiraTableMD = goldmark.New(goldmark.WithExtensions(extension.Table))

// jiraTable is a Markdown table in Jira's markup: its rows, and where the
// table's last line ends in the source.
type jiraTable struct {
	rows []string
	end  int
}

// jiraTables finds the tables of md as the renderer reads them (none in a
// code block), by the offset of the line each starts on. The line of dashes
// under the header is no row.
func jiraTables(md string, att jiraFiles) map[int]jiraTable {
	if !strings.Contains(md, "|") {
		return nil
	}
	src := []byte(md)
	lineEnd := func(at int) int {
		if i := bytes.IndexByte(src[min(at, len(src)):], '\n'); i >= 0 {
			return at + i
		}
		return len(src)
	}
	out := map[int]jiraTable{}
	ast.Walk(jiraTableMD.Parser().Parse(text.NewReader(src)), func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering || n.Kind() != east.KindTable {
			return ast.WalkContinue, nil
		}
		tb, start := jiraTable{}, -1
		for row := n.FirstChild(); row != nil; row = row.NextSibling() {
			sep, at := "|", -1
			if row.Kind() == east.KindTableHeader {
				sep = "||"
			}
			line := sep
			for c := row.FirstChild(); c != nil; c = c.NextSibling() {
				cell := " " // an empty cell: "||" would start a header cell
				if c.Lines().Len() > 0 {
					seg := c.Lines().At(0)
					if at < 0 {
						at = seg.Start
					}
					if s := strings.TrimSpace(string(seg.Value(src))); s != "" {
						cell = jiraInline(s, att)
					}
				}
				line += cell + sep
			}
			if at < 0 {
				return ast.WalkSkipChildren, nil // a row without a place: the table stays as written
			}
			if start < 0 {
				start = bytes.LastIndexByte(src[:at], '\n') + 1
				tb.end = lineEnd(lineEnd(start) + 1) // the line of dashes
			}
			tb.end = max(tb.end, lineEnd(at))
			tb.rows = append(tb.rows, line)
		}
		if start >= 0 {
			out[start] = tb
		}
		return ast.WalkSkipChildren, nil
	})
	return out
}

// jiraMarkup turns finding Markdown into Jira wiki markup, plain enough:
// code blocks, tables, headings, lists, links, bold and inline code, and the
// files att has (nil: none). What the finding says is text there, never markup
// of Jira's own: braces are escaped outside code blocks, and a code block
// cannot end itself (jiraBlock).
func jiraMarkup(md string, att jiraFiles) string {
	var out, block []string
	tables := jiraTables(md, att)
	var open byte // the fence character of the code block the line is in, or 0
	openLen, info, off, skip := 0, "", 0, 0
	for _, line := range strings.Split(md, "\n") {
		at := off
		off += len(line) + 1
		if c, n, rest, ok := fence(line); ok && open == 0 {
			open, openLen, info, block = c, n, rest, nil
			continue
		} else if ok && c == open && n >= openLen && rest == "" {
			out = append(out, jiraBlock(info, block)...)
			open = 0
			continue
		}
		if open != 0 {
			block = append(block, line)
			continue
		}
		if at < skip {
			continue // a line of a table already written
		}
		if tb, ok := tables[at]; ok {
			out = append(out, tb.rows...)
			skip = tb.end
			continue
		}
		prefix := ""
		switch {
		case mdHeading.MatchString(line):
			m := mdHeading.FindStringSubmatch(line)
			prefix, line = fmt.Sprintf("h%d. ", max(len(m[1]), 3)), m[2] // below the section's h2
		case mdBullet.MatchString(line):
			m := mdBullet.FindStringSubmatch(line)
			prefix, line = strings.Repeat("*", len(m[1])/2+1)+" ", m[2]
		case mdNumber.MatchString(line):
			m := mdNumber.FindStringSubmatch(line)
			prefix, line = strings.Repeat("#", len(m[1])/2+1)+" ", m[2]
		}
		out = append(out, prefix+jiraInline(line, att))
	}
	if open != 0 {
		out = append(out, jiraBlock(info, block)...)
	}
	return strings.Join(out, "\n")
}
