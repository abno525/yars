package export

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
)

// confAPI is what a push needs of a Confluence. Data Center and Cloud have
// the same things at different addresses and in different forms: confServer
// and confCloud.
type confAPI interface {
	// page is the page as it is now, nil when it is gone, in the trash or in
	// another space than the destination's.
	page(ctx context.Context, id string) (*confPage, error)
	create(ctx context.Context, title, storage string) (confPage, error)
	update(ctx context.Context, id string, version int, title, storage string) (confPage, error)
	files(ctx context.Context, page string) ([]confFile, error)
	// upload attaches pic to the page; old is the page's file of that name
	// (no ID for none).
	upload(ctx context.Context, page string, pic pagePic, old confFile) error
	remove(ctx context.Context, f confFile) error
}

// confPage is a page as a push needs it.
type confPage struct {
	ID      string
	Version int
	URL     string
}

// confFile is an attachment of a page.
type confFile struct{ ID, Title, Comment string }

// pagePic is a finding's picture as an attachment of the page.
type pagePic struct {
	name, ct string
	data     []byte
}

// sum marks the picture's bytes in the comment of its attachment.
func (p pagePic) sum() string {
	h := sha256.Sum256(p.data)
	return "sha256:" + hex.EncodeToString(h[:])
}

// confSite is the destination both kinds of Confluence are reached at.
type confSite struct {
	r             *Runner
	l             login
	base          string // without a slash at its end
	space, parent string
}

// confluenceAPI is the destination's Confluence, Cloud or Data Center by its
// address.
func (r *Runner) confluenceAPI(c *ConfluenceConf, l login) confAPI {
	s := confSite{r: r, l: l, base: strings.TrimRight(c.BaseURL, "/"), space: c.Space, parent: c.ParentID}
	if !cloudURL(c.BaseURL) {
		return confServer{s}
	}
	// Cloud has Confluence under /wiki, which an address may lack, or have
	// more after
	u, _ := url.Parse(c.BaseURL)
	path, _, _ := strings.Cut(u.Path, "/wiki")
	s.base = u.Scheme + "://" + u.Host + strings.TrimRight(path, "/") + "/wiki"
	return &confCloud{confSite: s}
}

// do sends in as JSON (nil for none) and reads the answer into out (nil for
// none).
func (s confSite) do(ctx context.Context, what, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	data, err := s.r.call(ctx, what, s.l, method, s.base+path, body)
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s failed: the answer can't be read: %v", what, err)
	}
	return nil
}

// sendFile uploads pic to path as a form, with its sum as the comment.
func (s confSite) sendFile(ctx context.Context, method, path string, pic pagePic) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, _ := mw.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="file"; filename="` + pic.name + `"`},
		"Content-Type":        {pic.ct},
	})
	part.Write(pic.data)
	mw.WriteField("comment", pic.sum())
	mw.WriteField("minorEdit", "true") // no mail to the page's watchers
	mw.Close()
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Atlassian-Token", "no-check") // uploads are refused without it
	_, err = s.r.send(req, "confluence upload of "+pic.name, s.l)
	return err
}

const confPush = "confluence push"

// confLinks are the links of an answer: where a page is read.
type confLinks struct{ Base, Webui, Next string }

// confServer is a self-hosted Confluence (Data Center, Server), by its
// content API: developer.atlassian.com/server/confluence/rest.
type confServer struct{ confSite }

const confContent = "/rest/api/content"

// serverPage is a page as the content API gives it.
type serverPage struct {
	ID      string
	Version struct{ Number int }
	Space   struct{ Key string }
	Links   confLinks `json:"_links"`
}

func (p serverPage) page() confPage {
	return confPage{ID: p.ID, Version: p.Version.Number, URL: p.Links.Base + p.Links.Webui}
}

func (s confServer) page(ctx context.Context, id string) (*confPage, error) {
	var p serverPage
	err := s.do(ctx, confPush, "GET", confContent+"/"+url.PathEscape(id)+"?expand=version,space", nil, &p)
	if notFound(err) || err == nil && (p.ID == "" || p.Space.Key != "" && !strings.EqualFold(p.Space.Key, s.space)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := p.page()
	return &out, nil
}

// body is a page as it is written.
func (s confServer) body(title, storage string) map[string]any {
	b := map[string]any{
		"type":  "page",
		"title": title,
		"space": map[string]string{"key": s.space},
		"body":  map[string]any{"storage": map[string]string{"value": storage, "representation": "storage"}},
	}
	if s.parent != "" {
		b["ancestors"] = []map[string]string{{"id": s.parent}}
	}
	return b
}

func (s confServer) create(ctx context.Context, title, storage string) (confPage, error) {
	var p serverPage
	err := s.do(ctx, confPush, "POST", confContent, s.body(title, storage), &p)
	return p.page(), err
}

func (s confServer) update(ctx context.Context, id string, version int, title, storage string) (confPage, error) {
	b := s.body(title, storage)
	b["id"], b["version"] = id, map[string]int{"number": version}
	var p serverPage
	err := s.do(ctx, confPush, "PUT", confContent+"/"+url.PathEscape(id), b, &p)
	return p.page(), err
}

// files follows the list's next link: a server may give fewer than asked for.
func (s confServer) files(ctx context.Context, page string) ([]confFile, error) {
	var all []confFile
	for {
		q := url.Values{"start": {strconv.Itoa(len(all))}, "limit": {"200"}}
		var got struct {
			Results []struct {
				ID, Title            string
				Metadata, Extensions struct{ Comment string }
			}
			Links confLinks `json:"_links"`
		}
		err := s.do(ctx, "confluence attachment list", "GET", confContent+"/"+url.PathEscape(page)+"/child/attachment?"+q.Encode(), nil, &got)
		if err != nil {
			return nil, err
		}
		for _, a := range got.Results { // the comment's place is by Confluence version
			all = append(all, confFile{a.ID, a.Title, cmp.Or(a.Metadata.Comment, a.Extensions.Comment)})
		}
		if got.Links.Next == "" || len(got.Results) == 0 {
			return all, nil
		}
	}
}

// upload makes a new file, or a new version of one, which is taken at that
// file's data only: a second file of a name is refused.
func (s confServer) upload(ctx context.Context, page string, pic pagePic, old confFile) error {
	path := confContent + "/" + url.PathEscape(page) + "/child/attachment"
	if old.ID != "" {
		path += "/" + url.PathEscape(old.ID) + "/data"
	}
	return s.sendFile(ctx, "POST", path, pic)
}

func (s confServer) remove(ctx context.Context, f confFile) error {
	return s.do(ctx, "confluence delete of "+f.Title, "DELETE", confContent+"/"+url.PathEscape(f.ID), nil, nil)
}

// confCloud is Confluence Cloud, by version 2 of its API:
// developer.atlassian.com/cloud/confluence/rest/v2. Version 1, which is like
// Data Center's, is gone but for the upload of an attachment, which version 2
// lacks.
type confCloud struct {
	confSite
	spaceID string // the space's id, once asked for
}

const confV2 = "/api/v2"

// cloudPageAnswer is a page as version 2 gives it.
type cloudPageAnswer struct {
	ID, Status, SpaceID string
	Version             struct{ Number int }
	Links               confLinks `json:"_links"`
}

func (p cloudPageAnswer) page() confPage {
	return confPage{ID: p.ID, Version: p.Version.Number, URL: p.Links.Base + p.Links.Webui}
}

// needSpace asks for the id of the destination's space, which version 2
// takes in place of its key.
func (s *confCloud) needSpace(ctx context.Context) error {
	if s.spaceID != "" {
		return nil
	}
	var got struct{ Results []struct{ ID, Key string } }
	if err := s.do(ctx, confPush, "GET", confV2+"/spaces?"+url.Values{"keys": {s.space}}.Encode(), nil, &got); err != nil {
		return err
	}
	if len(got.Results) == 0 || got.Results[0].ID == "" {
		return fmt.Errorf("%s failed: there is no space %s that the account can see", confPush, s.space)
	}
	s.spaceID = got.Results[0].ID
	return nil
}

func (s *confCloud) page(ctx context.Context, id string) (*confPage, error) {
	var p cloudPageAnswer
	err := s.do(ctx, confPush, "GET", confV2+"/pages/"+url.PathEscape(id), nil, &p)
	if notFound(err) || err == nil && (p.ID == "" || p.Status != "current") {
		return nil, nil
	}
	if err == nil {
		err = s.needSpace(ctx)
	}
	if err != nil {
		return nil, err
	}
	if p.SpaceID != s.spaceID {
		return nil, nil
	}
	out := p.page()
	return &out, nil
}

// body is a page as it is written.
func (s *confCloud) body(title, storage string) map[string]any {
	b := map[string]any{
		"status": "current",
		"title":  title,
		"body":   map[string]string{"representation": "storage", "value": storage},
	}
	if s.parent != "" {
		b["parentId"] = s.parent
	}
	return b
}

func (s *confCloud) create(ctx context.Context, title, storage string) (confPage, error) {
	if err := s.needSpace(ctx); err != nil {
		return confPage{}, err
	}
	b := s.body(title, storage)
	b["spaceId"] = s.spaceID
	var p cloudPageAnswer
	err := s.do(ctx, confPush, "POST", confV2+"/pages", b, &p)
	return p.page(), err
}

func (s *confCloud) update(ctx context.Context, id string, version int, title, storage string) (confPage, error) {
	b := s.body(title, storage)
	b["id"], b["version"] = id, map[string]int{"number": version}
	var p cloudPageAnswer
	err := s.do(ctx, confPush, "PUT", confV2+"/pages/"+url.PathEscape(id), b, &p)
	return p.page(), err
}

// files follows the list by the cursor in its next link.
func (s *confCloud) files(ctx context.Context, page string) ([]confFile, error) {
	var all []confFile
	cursor := ""
	for {
		q := url.Values{"limit": {"250"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var got struct {
			Results []confFile
			Links   confLinks `json:"_links"`
		}
		err := s.do(ctx, "confluence attachment list", "GET", confV2+"/pages/"+url.PathEscape(page)+"/attachments?"+q.Encode(), nil, &got)
		if err != nil {
			return nil, err
		}
		all = append(all, got.Results...)
		next, err := url.Parse(got.Links.Next)
		if err != nil || next.Query().Get("cursor") == "" || next.Query().Get("cursor") == cursor {
			return all, nil
		}
		cursor = next.Query().Get("cursor")
	}
}

// upload makes a new file or a new version of the one with its name: Cloud
// takes both in one call.
func (s *confCloud) upload(ctx context.Context, page string, pic pagePic, _ confFile) error {
	return s.sendFile(ctx, "PUT", confContent+"/"+url.PathEscape(page)+"/child/attachment", pic)
}

// remove names the file by its number alone: lists give "att" before it.
func (s *confCloud) remove(ctx context.Context, f confFile) error {
	return s.do(ctx, "confluence delete of "+f.Title, "DELETE", confV2+"/attachments/"+url.PathEscape(strings.TrimPrefix(f.ID, "att")), nil, nil)
}
