package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	east "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/refs"
	"github.com/abno525/yars/internal/render"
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
		lost := "" // the issue that was not found
		// put updates an issue; false when it is deleted, or the key may not see it
		put := func(key string) (bool, error) {
			_, err := call("PUT", base+"/rest/api/2/issue/"+url.PathEscape(key), update)
			if notFound(err) {
				lost = key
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
		if action == "created" {
			it.NotFound = lost
		}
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
	mdMarker  = regexp.MustCompile(`^\s*(?:[-*+]|[0-9]{1,9}[.)])\s+`)
	mdRule    = regexp.MustCompile(`^ {0,3}(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$`)
	mdEscaped = regexp.MustCompile("\\\\[!-/:-@\\[-`{-~]|&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]*);")
)

// zwsp is a zero-width space: it parts two characters Jira would read
// together, and shows as nothing.
const zwsp = string(rune(0x200b))

// jiraEsc is s with a backslash before every character that is markup in
// Jira's wiki notation, whether or not it would be read so where it stands.
// Between two letters or digits, and alone between two spaces, _ - and + are no
// markup and stay. A backslash of the text itself cannot be escaped so: two of
// them are a line break. Before a letter or digit it is no escape and stays,
// anywhere else it is written as its HTML entity, as Atlassian advises.
func jiraEsc(s string) string {
	word := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	var b strings.Builder
	rs := []rune(s)
	for i, r := range rs {
		var before, after rune // 0 at the ends: what stands there is not known
		if i > 0 {
			before = rs[i-1]
		}
		if i+1 < len(rs) {
			after = rs[i+1]
		}
		switch r {
		case '\\':
			if before == '\\' || !word(after) {
				b.WriteString("&#92;")
				continue
			}
		case '{', '}', '[', ']', '|', '!', '*', '^', '~':
			b.WriteByte('\\')
		case '_', '-', '+':
			if !(word(before) && word(after)) && !(before == ' ' && after == ' ') {
				b.WriteByte('\\')
			}
		case '?': // two of them are a citation
			if before == '?' || after == '?' {
				b.WriteByte('\\')
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

// bareURL is a web address in text. What ends the sentence around it is taken
// off by bareEnd.
var bareURL = regexp.MustCompile(`(?i)https?://[^\s<>"]+`)

// bareEnd is where the address u ends: before punctuation, and before a bracket
// that was opened outside it.
func bareEnd(u string) int {
	for n := len(u); n > 0; n-- {
		c := u[n-1]
		if i := strings.IndexByte(")]}", c); i >= 0 {
			if strings.Count(u[:n], string(c)) <= strings.Count(u[:n], "([{"[i:i+1]) {
				return n
			}
		} else if !strings.ContainsRune(".,;:!?'*_~", rune(c)) {
			return n
		}
	}
	return 0
}

// jiraPlain is s as text (jiraEsc) in which a web address stays one: a
// backslash would become part of it. An address with markup in it is written as
// a link, whose text shows it as it is.
func jiraPlain(s string) string {
	var b strings.Builder
	done := 0
	for _, at := range bareURL.FindAllStringIndex(s, -1) {
		u := s[at[0]:at[1]]
		u = u[:bareEnd(u)]
		b.WriteString(jiraEsc(s[done:at[0]]))
		done = at[0] + len(u)
		if a := jiraURL(u); a != u {
			u = "[" + jiraEsc(u) + "|" + a + "]"
		}
		b.WriteString(u)
	}
	b.WriteString(jiraEsc(s[done:]))
	return b.String()
}

// jiraURL is an address with the characters that would end it, or a link
// around it, as percent codes.
func jiraURL(u string) string {
	var b strings.Builder
	for _, r := range u {
		if r <= ' ' || r == 0x7f || strings.ContainsRune(`{}[]|!\*^<>"`, r) {
			fmt.Fprintf(&b, "%%%02X", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// jiraLeads reports whether a link to dest is one in the issue too: to the web
// or a mail address. Jira reads other forms as its own, ~name as a person and
// #name as a place on the page.
func jiraLeads(dest string) bool {
	scheme, rest, ok := strings.Cut(dest, ":")
	switch strings.ToLower(scheme) {
	case "http", "https":
		return ok && strings.HasPrefix(rest, "//")
	case "mailto":
		return ok
	}
	return false
}

var (
	jiraBlockWord = regexp.MustCompile(`(?i)^(\s*)(h[1-6]\.|bq\.)(\s|$)`)
	jiraHash      = regexp.MustCompile(`^(\s*)#`)
)

// jiraLine is s, whose characters are escaped, as the text of a line or a cell:
// what only means something at its start, a heading, a quotation and a numbered
// list, is text too. h1. has no character that can be escaped; without a space
// after it, it is a host's name, which must stay fit to copy.
func jiraLine(s string) string {
	return jiraHash.ReplaceAllString(jiraBlockWord.ReplaceAllString(s, "${1}"+zwsp+"$2$3"), `$1\#`)
}

// jiraCell is s as the text of one table cell.
func jiraCell(s string) string {
	s = jiraLine(jiraPlain(strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")))
	if s == "" {
		return " " // "||" would start a header cell
	}
	return s
}

// jiraRef is a reference as a table cell: its ID, which leads to its page, and
// its name.
func jiraRef(r refs.Ref) string {
	out := r.ID
	if r.URL != "" {
		out = "[" + r.ID + "|" + r.URL + "]"
	}
	if r.Name != "" {
		out += " " + jiraCell(r.Name)
	}
	return out
}

// jiraFiles gives the name in the issue of a file the text uses
// ("attachments/<file>"); image is true for a picture, false for a link. ok is
// false for one the issue does not get.
type jiraFiles func(rel string, image bool) (name string, ok bool)

// jiraInlineMD reads what stands in one line of Markdown as the pages do, but
// for HTML, which stays as it was written. It knows no blocks: jiraMarkup has
// read the line's own already.
var jiraInlineMD = parser.NewParser(
	parser.WithBlockParsers(util.Prioritized(parser.NewParagraphParser(), 100)),
	parser.WithInlineParsers(
		util.Prioritized(parser.NewCodeSpanParser(), 100),
		util.Prioritized(parser.NewLinkParser(), 200),
		util.Prioritized(parser.NewAutoLinkParser(), 300),
		util.Prioritized(parser.NewEmphasisParser(), 500),
		util.Prioritized(extension.NewStrikethroughParser(), 500),
		util.Prioritized(extension.NewLinkifyParser(), 999),
	),
)

// mdText is a piece of Markdown text as it reads: without the backslash of an
// escaped character, and with the character an entity stands for. One that
// would end the line is a space.
func mdText(s string) string {
	return mdEscaped.ReplaceAllStringFunc(s, func(m string) string {
		if m[0] == '\\' {
			return m[1:]
		}
		return strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
				return ' '
			}
			return r
		}, html.UnescapeString(m))
	})
}

// jiraInline is one line (or table cell) of Markdown text in Jira's markup:
// its emphasis, inline code, links and pictures, and everything else as text
// (jiraPlain). A picture and a link to an attached file lead to the issue's own
// file, when att (nil: none) has one. Of any other picture the text stays, and
// another link to a file reads as its name, as in the documents (linkNames).
func jiraInline(s string, att jiraFiles) string {
	s = strings.ReplaceAll(s, "\x00", string(unicode.ReplacementChar)) // as Markdown reads a zero byte
	body := strings.TrimLeft(s, " \t")
	w := jiraWriter{src: []byte(body), att: att}
	return s[:len(s)-len(body)] + jiraLine(w.inside(jiraInlineMD.Parse(text.NewReader(w.src))))
}

// jiraWriter writes what stands in a line. Text is gathered in plain until some
// markup follows: the parser splits it at will, and an address or a word is
// seen whole only.
type jiraWriter struct {
	src        []byte
	att        jiraFiles
	out, plain strings.Builder
}

// inside is what stands in n.
func (w *jiraWriter) inside(n ast.Node) string {
	in := jiraWriter{src: w.src, att: w.att}
	in.nodes(n)
	in.markup("")
	return in.out.String()
}

// markup writes s as it is.
func (w *jiraWriter) markup(s string) {
	w.out.WriteString(jiraPlain(w.plain.String()))
	w.plain.Reset()
	w.out.WriteString(s)
}

func (w *jiraWriter) nodes(parent ast.Node) {
	for n := parent.FirstChild(); n != nil; n = n.NextSibling() {
		switch n := n.(type) {
		case *ast.Text:
			w.plain.WriteString(mdText(string(n.Segment.Value(w.src))))
		case *ast.AutoLink:
			w.plain.Write(n.Label(w.src))
		case *ast.CodeSpan:
			w.markup("{{" + jiraEsc(w.words(n)) + "}}")
		case *ast.Emphasis:
			mark := "_"
			if n.Level == 2 {
				mark = "*"
			}
			w.markup(mark + w.inside(n) + mark)
		case *east.Strikethrough:
			w.markup("-" + w.inside(n) + "-")
		case *ast.Image:
			w.image(n)
		case *ast.Link:
			w.link(n)
		default:
			w.nodes(n)
		}
	}
}

// words is the text of n without its markup.
func (w *jiraWriter) words(n ast.Node) string {
	var b strings.Builder
	ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if t, ok := c.(*ast.Text); ok && entering {
			s := string(t.Segment.Value(w.src))
			if c.Parent().Kind() != ast.KindCodeSpan {
				s = mdText(s)
			}
			b.WriteString(s)
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

func (w *jiraWriter) image(n *ast.Image) {
	if dest := string(n.Destination); w.att != nil && attachmentRef.MatchString(dest) {
		if name, ok := w.att(dest, true); ok {
			w.markup("!" + name + "!")
			return
		}
	}
	w.plain.WriteString("[image: " + w.words(n) + "]")
}

func (w *jiraWriter) link(n *ast.Link) {
	dest, label := string(n.Destination), w.inside(n)
	to := "" // how Jira writes the address, "" for none
	if attachmentRef.MatchString(dest) {
		file := strings.TrimPrefix(dest, "attachments/")
		name := "{{" + jiraEsc(file) + "}}"
		own := w.words(n) == file // the text is the file's name
		if w.att != nil {
			if sent, ok := w.att(dest, false); ok {
				to = "^" + sent
			}
		}
		switch {
		case to == "" && own:
			w.markup(name)
			return
		case to == "":
			w.markup(label + " (" + name + ")")
			return
		case own:
			label = ""
		}
	} else if jiraLeads(dest) {
		to = jiraURL(dest)
	} else {
		w.markup(label)
		w.plain.WriteString(" (" + dest + ")")
		return
	}
	switch {
	case label == "":
		w.markup("[" + to + "]")
	case strings.ContainsAny(label, "[]|"): // Jira may end the text there
		w.markup(label + " ([" + to + "])")
	default:
		w.markup("[" + label + "|" + to + "]")
	}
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
// character, how many of them, and what follows them. Backticks with another
// behind them are inline code.
func fence(line string) (c byte, n int, info string, ok bool) {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "```") && !strings.HasPrefix(t, "~~~") {
		return 0, 0, "", false
	}
	c = t[0]
	for n < len(t) && t[n] == c {
		n++
	}
	if c == '`' && strings.Contains(t[n:], "`") {
		return 0, 0, "", false
	}
	return c, n, strings.TrimSpace(t[n:]), true
}

// jiraBlockMD reads the blocks of a text as the pages' renderer does.
var jiraBlockMD = goldmark.New(goldmark.WithExtensions(render.Tables))

// lineStart is where the line of src with the offset at begins.
func lineStart(src []byte, at int) int { return bytes.LastIndexByte(src[:at], '\n') + 1 }

// quoted reports whether n stands in a quotation, whose lines stay as typed.
func quoted(n ast.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == ast.KindBlockquote {
			return true
		}
	}
	return false
}

// jiraDepth is how many lists of an issue stand in each other at most. The
// markers of a deeper one are text.
const jiraDepth = 20

// jiraItems finds the lines of doc that begin a list item, by their offset, and
// what stands in Jira for the markers of each, from the outer list to the inner:
// "- - x" has two. A line of a paragraph can look like one: "2021. Nobody". A
// mark is a character for each list the item is in, or its number, as text, where
// Jira would give it another one. The lines of a quotation stay as typed.
func jiraItems(doc ast.Node, src []byte) map[int][]string {
	out := map[int][]string{}
	marks := map[ast.Node]string{} // a list → its items' mark, none for one with numbers as text
	depth := 0
	ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		l, ok := n.(*ast.List)
		switch {
		case n.Kind() == ast.KindBlockquote:
			return ast.WalkSkipChildren, nil
		case !ok:
			return ast.WalkContinue, nil
		case !entering:
			depth--
			return ast.WalkContinue, nil
		}
		if depth++; depth > jiraDepth {
			return ast.WalkSkipChildren, nil
		}
		// Jira would join a list that begins an item to the one of the item before
		begins := l.PreviousSibling() == nil && l.Parent().Kind() == ast.KindListItem
		numbers := l.IsOrdered() && (begins || !jiraCounts(l, src, depth))
		if outer := marks[l.Parent().Parent()]; !l.IsOrdered() {
			marks[l] = outer + "*"
		} else if !numbers {
			marks[l] = outer + "#"
		}
		num := l.Start
		for item := l.FirstChild(); item != nil; item = item.NextSibling() {
			mark := marks[l]
			if numbers {
				mark = fmt.Sprintf("%d%c", num, l.Marker)
				num++
			}
			if at, ok := itemLine(item, src); ok {
				out[at] = append(out[at], mark)
			}
		}
		return ast.WalkContinue, nil
	})
	return out
}

// itemLine is the line on which the text of a list item begins; ok is false for
// one without text, or with a code block before it, whose lines begin under the
// marker.
func itemLine(item ast.Node, src []byte) (at int, ok bool) {
	first := item.FirstChild()
	for first != nil && (first.Kind() == ast.KindList || first.Kind() == ast.KindListItem || first.Kind() == ast.KindBlockquote) {
		first = first.FirstChild()
	}
	if first == nil || first.Lines().Len() == 0 {
		return 0, false
	}
	switch first.Kind() {
	case ast.KindTextBlock, ast.KindParagraph, ast.KindHeading, ast.KindHTMLBlock: // "- <tenant>" is HTML
		return lineStart(src, first.Lines().At(0).Start), true
	}
	return 0, false
}

// jiraCounts reports whether Jira numbers the list l as the finding does: it
// counts from 1, and begins again after anything but another item with its text
// behind its marker. depth is 1 for a list that is in no other, 2 for one in it.
func jiraCounts(l *ast.List, src []byte, depth int) bool {
	ok := true
	ast.Walk(l, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			if n.Kind() == ast.KindList {
				depth--
			}
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.List:
			ok = n.IsTight && (!n.IsOrdered() || n.Start == 1) && depth <= jiraDepth
			depth++
		case *ast.ListItem:
			t, isText := n.FirstChild().(*ast.TextBlock)
			if ok = isText && t.Lines().Len() > 0; ok {
				at := t.Lines().At(0).Start
				ok = len(bytes.TrimSpace(src[lineStart(src, at):at])) > 0 // else the marker has a line of its own
			}
		case *ast.TextBlock:
			return ast.WalkSkipChildren, nil
		default:
			ok = false
		}
		if !ok {
			return ast.WalkStop, nil
		}
		return ast.WalkContinue, nil
	})
	return ok
}

// jiraWhole is a table or an indented code block in Jira's markup: its lines, and
// where the last one ends in the source.
type jiraWhole struct {
	rows []string
	end  int
}

// jiraWholes finds the tables and the indented code of doc, by the offset of the
// line each starts on. The line of dashes under a table's header is no row.
func jiraWholes(doc ast.Node, src []byte, att jiraFiles) map[int]jiraWhole {
	lineEnd := func(at int) int {
		if i := bytes.IndexByte(src[min(at, len(src)):], '\n'); i >= 0 {
			return at + i
		}
		return len(src)
	}
	// the number of an item that begins with n, on the line of the offset at
	number := func(n ast.Node, at int) []string {
		if m := strings.Trim(string(src[lineStart(src, at):at]), " \t|"); strings.ContainsAny(m, "0123456789") && !quoted(n) {
			return []string{jiraInline(m, nil)}
		}
		return nil
	}
	out := map[int]jiraWhole{}
	ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering && n.Kind() == ast.KindCodeBlock && n.Lines().Len() > 0 && !quoted(n) {
			lines := n.Lines().Sliced(0, n.Lines().Len())
			var body []string
			for _, seg := range lines {
				body = append(body, strings.TrimRight(string(seg.Value(src)), "\r\n"))
			}
			rows := append(number(n, lines[0].Start), jiraBlock("", body)...)
			out[lineStart(src, lines[0].Start)] = jiraWhole{rows, lineEnd(lines[len(lines)-1].Start)}
		}
		if !entering || n.Kind() != east.KindTable {
			return ast.WalkContinue, nil
		}
		tb, start := jiraWhole{}, -1
		for row := n.FirstChild(); row != nil; row = row.NextSibling() {
			sep, at := "|", -1
			if row.Kind() == east.KindTableHeader {
				sep = "||"
			}
			var line strings.Builder
			line.WriteString(sep)
			for c := row.FirstChild(); c != nil; c = c.NextSibling() {
				cell := " " // an empty cell: "||" would start a header cell
				if c.Lines().Len() > 0 {
					seg := c.Lines().At(0)
					if at < 0 {
						at = seg.Start
					}
					if s := strings.TrimSpace(string(seg.Value(src))); s != "" {
						// \| is a bar in a cell, in its code too
						cell = jiraInline(strings.ReplaceAll(s, `\|`, "|"), att)
					}
				}
				line.WriteString(cell + sep)
			}
			if at < 0 {
				return ast.WalkSkipChildren, nil // a row without a place: the table stays as written
			}
			if start < 0 {
				start = lineStart(src, at)
				tb.rows = number(n, at)
				tb.end = lineEnd(lineEnd(start) + 1) // the line of dashes
			}
			tb.end = max(tb.end, lineEnd(at))
			tb.rows = append(tb.rows, line.String())
		}
		if start >= 0 {
			out[start] = tb
		}
		return ast.WalkSkipChildren, nil
	})
	return out
}

// jiraMarkup turns finding Markdown into Jira wiki markup, plain enough:
// code blocks, tables, headings, rules, lists, links, emphasis and inline code,
// and the files att has (nil: none). What the finding says is text there, never
// markup of Jira's own: it is escaped outside code blocks (jiraEsc, jiraLine),
// and a code block cannot end itself (jiraBlock).
func jiraMarkup(md string, att jiraFiles) string {
	var out, block []string
	src := []byte(md)
	doc := jiraBlockMD.Parser().Parse(text.NewReader(src))
	wholes, items := jiraWholes(doc, src, att), jiraItems(doc, src)
	var open byte // the fence character of the code block the line is in, or 0
	openLen, info, off, skip := 0, "", 0, 0
	for _, line := range strings.Split(md, "\n") {
		at := off
		off += len(line) + 1
		if at < skip {
			continue // a line of a table or of indented code already written
		}
		if c, n, rest, ok := fence(line); ok && open == 0 && wholes[at].rows == nil {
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
		if w, ok := wholes[at]; ok {
			out = append(out, w.rows...)
			skip = w.end
			continue
		}
		if mdRule.MatchString(line) {
			out = append(out, "----")
			continue
		}
		prefix := ""
		if m := mdHeading.FindStringSubmatch(line); m != nil {
			prefix, line = fmt.Sprintf("h%d. ", max(len(m[1]), 3)), m[2] // below the section's h2
		} else {
			marks := items[at]
			for i := range marks {
				m := mdMarker.FindString(line)
				if m == "" { // the outer markers have lines of their own
					marks = marks[len(marks)-i:]
					break
				}
				line = line[len(m):]
			}
			for i, m := range marks {
				if i == len(marks)-1 {
					prefix = m + " "
				} else if strings.Trim(m, "*#") != "" { // a number as text, which the inner mark has not
					out = append(out, m)
				}
			}
		}
		out = append(out, prefix+jiraInline(line, att))
	}
	if open != 0 {
		out = append(out, jiraBlock(info, block)...)
	}
	return strings.Join(out, "\n")
}
