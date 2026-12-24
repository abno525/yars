package export

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// SentFiles remembers what was uploaded to the issues of one destination and
// target for the input's engagement (db.ExportFiles).
type SentFiles interface {
	List(finding string) ([]db.SentFile, error)
	Add(finding string, f db.SentFile) error
	Drop(finding, remoteID string) error
}

// issueFile is a file that a finding's text uses: its name in the issue, the
// SHA-256 of what is sent, and where the finding has it. image: as a picture.
type issueFile struct {
	name, sha, rel string
	image          bool
}

// issueBytes reads the file rel of f as its issue gets it, a picture as every
// export has it (readable). ok is false for one that is not sent: it is not
// there, it is evidence, of which git has a pointer only, or it is shown as a
// picture and is none.
func (in Input) issueBytes(f *finding.Finding, rel string, image bool) (name, ct string, data []byte, ok bool) {
	if data, ok = in.picture(f, rel); !ok {
		return "", "", nil, false
	}
	if _, pointer, err := store.ParsePointer(data); pointer || err != nil {
		return "", "", nil, false
	}
	ct = store.AttachmentType(data)
	if image {
		if data, ct, rel, ok = readable(data, ct, rel); !ok || !strings.HasPrefix(ct, "image/") {
			return "", "", nil, false
		}
	}
	return fileSafe(f.Meta.ID) + "-" + path.Base(rel), ct, data, ct != ""
}

// issueFiles is the hook jiraFile: it names each file the text uses and lists
// it in want, once. Of two different files of one name the second is not sent.
// It keeps the sums and not the bytes, so one file is in memory at a time.
func (in Input) issueFiles(want *[]issueFile) func(*finding.Finding, string, bool) (string, bool) {
	type use struct {
		rel   string
		image bool
	}
	names := map[use]string{} // "" for one that is not sent
	return func(f *finding.Finding, rel string, image bool) (string, bool) {
		u := use{rel, image}
		if name, seen := names[u]; seen {
			return name, name != ""
		}
		names[u] = ""
		name, _, data, ok := in.issueBytes(f, rel, image)
		if !ok {
			return "", false
		}
		sha := hexSum(data)
		if i := slices.IndexFunc(*want, func(w issueFile) bool { return w.name == name }); i < 0 {
			*want = append(*want, issueFile{name, sha, rel, image})
		} else if (*want)[i].sha != sha {
			return "", false
		}
		names[u] = name
		return name, true
	}
}

// shownFiles is att for the files alone that a report shows of the section
// body: one in a comment, in other raw HTML or in code is seen in no preview, so
// its author would not know that it is sent.
func shownFiles(body string, att jiraFiles) jiraFiles {
	if att == nil || !strings.Contains(body, "attachments/") {
		return att
	}
	pictures, links := map[string]bool{}, map[string]bool{}
	ast.Walk(md.Parser().Parse(text.NewReader([]byte(body))), func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		switch n := n.(type) {
		case *ast.Image:
			pictures[string(n.Destination)] = true
			return ast.WalkSkipChildren, nil // its text
		case *ast.Link:
			links[string(n.Destination)] = true
		}
		return ast.WalkContinue, nil
	})
	return func(rel string, image bool) (string, bool) {
		if image && !pictures[rel] || !image && !links[rel] {
			return "", false
		}
		return att(rel, image)
	}
}

func hexSum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// jiraFile is an attachment as Jira gives it. The id is a string in some
// answers and a number in others.
type jiraFile struct {
	ID             json.Number
	Self, Filename string
}

var digits = regexp.MustCompile(`^[0-9]+$`)

// id is the attachment's id, "" when the answer has none. Data Center's
// documentation shows an attachment without id: the last part of its address
// is taken then, when it can be one.
func (a jiraFile) id() string {
	for _, id := range []string{a.ID.String(), path.Base(a.Self)} {
		if digits.MatchString(id) {
			return id
		}
	}
	return ""
}

// jiraIssue is an issue whose files are made those of its finding.
type jiraIssue struct {
	r    *Runner
	l    login
	base string // of Jira's API
	what string // "jira F-001", for errors
	key  string
	in   Input
	f    *finding.Finding

	status Status // of the issue, once its files were listed
}

// sync makes the files of the issue those of want. had is what YARS uploaded
// before. New and changed files go up first and are remembered at once, then
// the copies no longer used are deleted. A file that fails keeps its old copy
// and does not hold up the others (but see ends): their old copies can have
// what was masked since. Only a file that is remembered and
// that the issue lists under the remembered id and name is ever deleted: every
// other one is somebody else's.
func (s *jiraIssue) sync(ctx context.Context, had []db.SentFile, want []issueFile) error {
	if len(had) == 0 && len(want) == 0 {
		return nil
	}
	listed, err := s.files(ctx)
	if err != nil {
		return err
	}
	var ours []db.SentFile
	for _, h := range had {
		if listed[h.RemoteID] == h.Name {
			ours = append(ours, h)
		} else if err := s.forget(h); err != nil { // deleted in Jira, or of another issue
			return err
		}
	}
	keep := map[string]bool{} // by id
	var failed error          // the first one: the other files are done all the same
	for _, w := range want {
		if i := slices.IndexFunc(ours, func(o db.SentFile) bool { return o.Name == w.name && o.SHA256 == w.sha }); i >= 0 {
			keep[ours[i].RemoteID] = true
			continue
		}
		err := s.upload(ctx, w)
		if err == nil {
			continue
		}
		if failed == nil {
			failed = err
		}
		if ends(ctx, err) {
			return failed
		}
		for _, o := range ours { // the text shows the old copy meanwhile
			keep[o.RemoteID] = keep[o.RemoteID] || o.Name == w.name
		}
	}
	for _, o := range ours {
		if keep[o.RemoteID] {
			continue
		}
		err := s.remove(ctx, o)
		if err == nil {
			err = s.forget(o)
		}
		if failed == nil {
			failed = err
		}
		if ends(ctx, err) {
			break
		}
	}
	return failed
}

// errNotKept: an upload is not in the database.
var errNotKept = errors.New("is not remembered")

// ends reports whether after err nothing more is asked about the issue's files:
// the time is over, Jira takes no key or asks for a pause, or an upload cannot
// be remembered, and another could not either.
func ends(ctx context.Context, err error) bool {
	return ctx.Err() != nil || statusOf(err) == http.StatusUnauthorized || TooMany(err) || errors.Is(err, errNotKept)
}

// files lists the issue's files, by id, and keeps its status, which the same
// answer has. A list that is cut off, missing or has a file without an id is an
// error: what is not seen in it would be sent again, or forgotten.
func (s *jiraIssue) files(ctx context.Context) (map[string]string, error) {
	what := s.what + " attachment list"
	data, err := s.r.call(ctx, what, s.l, "GET", s.base+"/issue/"+url.PathEscape(s.key)+"?fields=status,attachment", nil)
	if err != nil {
		return nil, err
	}
	var got struct {
		Fields struct {
			Status     json.RawMessage
			Attachment *[]jiraFile
		}
	}
	if err := json.Unmarshal(data, &got); err != nil {
		return nil, fmt.Errorf("%s failed: the answer %s", what, unread(err))
	}
	s.status = readStatus(got.Fields.Status)
	if got.Fields.Attachment == nil {
		return nil, fmt.Errorf("%s failed: the answer has none (are attachments switched on in Jira?)", what)
	}
	out := map[string]string{}
	for _, a := range *got.Fields.Attachment {
		id := a.id()
		if id == "" {
			return nil, fmt.Errorf("%s failed: a file has no id", what)
		}
		out[id] = a.Filename
	}
	return out, nil
}

// forget drops a remembered file.
func (s *jiraIssue) forget(o db.SentFile) error {
	if err := s.in.Files.Drop(s.f.Meta.ID, o.RemoteID); err != nil {
		return fmt.Errorf("%s: %s is not forgotten: %w", s.what, o.Name, err)
	}
	return nil
}

// upload sends one file and remembers it. One that cannot be remembered, or
// that Jira gave another name, is deleted again: nothing would delete it later.
func (s *jiraIssue) upload(ctx context.Context, w issueFile) error {
	name, ct, data, ok := s.in.issueBytes(s.f, w.rel, w.image)
	if !ok || name != w.name {
		return fmt.Errorf("%s: %s changed while it was sent", s.what, w.name)
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, _ := mw.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="file"; filename="` + name + `"`},
		"Content-Type":        {ct},
	})
	part.Write(data)
	mw.Close()
	req, err := http.NewRequestWithContext(ctx, "POST", s.base+"/issue/"+url.PathEscape(s.key)+"/attachments", &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Atlassian-Token", "no-check") // uploads are refused without it
	what := s.what + " upload of " + name
	answer, err := s.r.send(req, what, s.l)
	if statusOf(err) == http.StatusRequestEntityTooLarge {
		return fmt.Errorf("%w (larger than this Jira takes)", err)
	}
	if err != nil {
		return err
	}
	var got []jiraFile
	if err := json.Unmarshal(answer, &got); err != nil {
		return fmt.Errorf("%s: the answer %s", what, unread(err))
	}
	i := slices.IndexFunc(got, func(a jiraFile) bool { return a.id() != "" })
	if i < 0 {
		return fmt.Errorf("%s: the answer has no id", what)
	}
	sent := db.SentFile{Name: name, SHA256: hexSum(data), RemoteID: got[i].id()}
	if n := got[i].Filename; n != "" && n != name {
		err = fmt.Errorf("%s: Jira named it %s", what, s.l.quote(n))
	} else if err = s.in.Files.Add(s.f.Meta.ID, sent); err != nil {
		err = fmt.Errorf("%s %w: %w", what, errNotKept, err)
	}
	if err == nil {
		return nil
	}
	// also when the sender is gone meanwhile
	undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if derr := s.remove(undo, sent); derr != nil {
		return errors.Join(err, derr)
	}
	return err
}

// remove deletes a file of the issue. A 404 can also mean that attachments are
// switched off, so the issue's list says whether the file is gone.
func (s *jiraIssue) remove(ctx context.Context, o db.SentFile) error {
	_, err := s.r.call(ctx, s.what+" delete of "+o.Name, s.l, "DELETE", s.base+"/attachment/"+url.PathEscape(o.RemoteID), nil)
	if notFound(err) {
		if listed, lerr := s.files(ctx); lerr == nil {
			if _, there := listed[o.RemoteID]; !there {
				return nil
			}
		}
	}
	if c := statusOf(err); c == http.StatusForbidden || c == http.StatusNotFound { // another try alone does not help
		return fmt.Errorf("%w; delete it in Jira, then send again", err)
	}
	return err
}
