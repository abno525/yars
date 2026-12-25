package export

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image/png"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// memFiles is what was uploaded, in memory.
type memFiles struct {
	rows              map[string][]db.SentFile // by finding
	failAdd, failList bool
}

func (m *memFiles) List(finding string) ([]db.SentFile, error) {
	if m.failList {
		return nil, errors.New("disk I/O error")
	}
	return slices.Clone(m.rows[finding]), nil
}

func (m *memFiles) Add(finding string, f db.SentFile) error {
	if m.failAdd {
		return errors.New("disk I/O error")
	}
	if m.rows == nil {
		m.rows = map[string][]db.SentFile{}
	}
	m.rows[finding] = append(m.rows[finding], f)
	return nil
}

func (m *memFiles) Drop(finding, remoteID string) error {
	m.rows[finding] = slices.DeleteFunc(m.rows[finding], func(f db.SentFile) bool { return f.RemoteID == remoteID })
	return nil
}

// ids are the remembered ids of F-001, in order.
func (m *memFiles) ids() string {
	var out []string
	for _, f := range m.rows["F-001"] {
		out = append(out, f.RemoteID)
	}
	return strings.Join(out, " ")
}

// jiraSend sends F-001, whose text shows shot.png and links log.txt, to a
// destination with attachments on.
type jiraSend struct {
	t     *testing.T
	r     *Runner
	e     Exporter
	j     *fakeJira
	mem   *memFiles
	files map[string][]byte // "attachments/<file>"
	text  string            // the section Impact
	known map[string]Remote
}

func newJiraSend(t *testing.T) *jiraSend {
	t.Helper()
	r, e, j, _ := jiraSetup(t)
	e.Jira.Attachments = true
	return &jiraSend{t: t, r: r, e: e, j: j, mem: &memFiles{}, text: "![shot](attachments/shot.png)\n\nSee [log](attachments/log.txt).",
		files: map[string][]byte{"attachments/shot.png": pngBytes(), "attachments/log.txt": []byte("a log\n"), "attachments/unused.png": pngBytes()}}
}

func (s *jiraSend) input() Input {
	in := oneFinding(s.t)
	in.Findings[0].SetSection("Impact", s.text)
	in.Attachment = func(_ *finding.Finding, rel string) ([]byte, bool) {
		b, ok := s.files[rel]
		return b, ok
	}
	in.Files, in.Known = s.mem, s.known
	return in
}

// run sends and gives the calls about files, without the paths' start.
func (s *jiraSend) run() (Result, string, error) {
	s.t.Helper()
	s.j.calls = nil
	res, err := s.r.Run(context.Background(), s.e, s.input())
	var calls []string
	for _, c := range s.j.calls {
		c = strings.Replace(c, "/rest/api/2/", "", 1)
		if strings.HasPrefix(c, "GET issue/") || strings.HasSuffix(c, "/attachments") || strings.HasPrefix(c, "DELETE ") {
			calls = append(calls, c)
		}
	}
	return res, strings.Join(calls, ", "), err
}

// ok is run without an error and with these calls about files.
func (s *jiraSend) ok(what, calls string) Result {
	s.t.Helper()
	res, got, err := s.run()
	if err != nil {
		s.t.Fatalf("%s: %v", what, err)
	}
	if got != calls {
		s.t.Fatalf("%s: calls\n%s\nwant\n%s", what, got, calls)
	}
	return res
}

// fails is run with an error that has every one of wants; it gives the calls.
func (s *jiraSend) fails(what string, wants ...string) (Result, string) {
	s.t.Helper()
	res, calls, err := s.run()
	if err == nil {
		s.t.Fatalf("%s: no error, calls %s", what, calls)
	}
	for _, w := range wants {
		if !strings.Contains(err.Error(), w) {
			s.t.Errorf("%s: %v lacks %q", what, err, w)
		}
	}
	return res, calls
}

// has checks the names of the issue's files, in order.
func (s *jiraSend) has(what string, names ...string) {
	s.t.Helper()
	var got []string
	for _, a := range s.j.files["PEN-1"] {
		got = append(got, a.ID+":"+a.Name)
	}
	if !slices.Equal(got, names) {
		s.t.Errorf("%s: the issue has %v, want %v", what, got, names)
	}
}

func (s *jiraSend) description() string {
	s.t.Helper()
	f := s.j.bodies[len(s.j.bodies)-1]["fields"].(map[string]any)
	return f["description"].(string)
}

const (
	jList   = "GET issue/PEN-1"
	jUpload = "POST issue/PEN-1/attachments"
	jDelete = "DELETE attachment/"
)

// The files a finding's text uses go up after the text and are remembered;
// one it does not name stays. The next send of the same bytes sends none.
func TestJiraUploadsUsedFiles(t *testing.T) {
	s := newJiraSend(t)
	res := s.ok("first", jList+", "+jUpload+", "+jUpload)
	if it := res.Items[0]; it.Action != "created" || it.Remote.ID != "PEN-1" {
		t.Fatalf("item %+v", it)
	}
	if d := s.description(); !strings.Contains(d, "!F-001-shot.png!\n") || !strings.Contains(d, "See [log|^F-001-log.txt].") {
		t.Errorf("description:\n%s", d)
	}
	s.has("first", "1:F-001-shot.png", "2:F-001-log.txt")
	if a := s.j.files["PEN-1"]; a[0].Type != "image/png" || !bytes.Equal(a[0].Data, pngBytes()) || a[1].Type != "text/plain; charset=utf-8" || string(a[1].Data) != "a log\n" {
		t.Errorf("sent %+v", a)
	}
	want := []db.SentFile{{Name: "F-001-shot.png", SHA256: strings.TrimPrefix(sum(pngBytes()), "sha256:"), RemoteID: "1"},
		{Name: "F-001-log.txt", SHA256: strings.TrimPrefix(sum([]byte("a log\n")), "sha256:"), RemoteID: "2"}}
	if got := s.mem.rows["F-001"]; !slices.Equal(got, want) {
		t.Errorf("remembered %+v", got)
	}
	s.ok("the same bytes", jList)
	s.has("the same bytes", "1:F-001-shot.png", "2:F-001-log.txt")
}

// A changed file goes up before its old copy is deleted, so a picture is never
// missing; one the text no longer names is deleted.
func TestJiraReplacesAndDeletes(t *testing.T) {
	s := newJiraSend(t)
	s.ok("first", jList+", "+jUpload+", "+jUpload)
	s.files["attachments/shot.png"] = append(pngBytes(), 0)
	s.ok("changed", jList+", "+jUpload+", "+jDelete+"1")
	s.has("changed", "2:F-001-log.txt", "3:F-001-shot.png")
	if s.mem.ids() != "2 3" {
		t.Errorf("remembered %s", s.mem.ids())
	}
	s.text = "![shot](attachments/shot.png)"
	s.ok("not named", jList+", "+jDelete+"2")
	s.has("not named", "3:F-001-shot.png")
	s.text = "no file"
	s.ok("none named", jList+", "+jDelete+"3")
	if s.mem.ids() != "" {
		t.Errorf("remembered %s", s.mem.ids())
	}
	// nothing to send and nothing to delete: the issue is not asked
	s.ok("no files", "")
}

// Two copies of one file, as two sends at once leave them, become one.
func TestJiraDoubleUploadIsCleaned(t *testing.T) {
	s := newJiraSend(t)
	s.text = "![shot](attachments/shot.png)"
	s.ok("first", jList+", "+jUpload)
	twin := s.mem.rows["F-001"][0]
	twin.RemoteID = "77"
	s.mem.Add("F-001", twin)
	s.j.files["PEN-1"] = append(s.j.files["PEN-1"], jiraAtt{ID: "77", Name: twin.Name})
	s.ok("again", jList+", "+jDelete+"77")
	s.has("again", "1:F-001-shot.png")
}

// What YARS did not upload stays, also under a name YARS uses, and an id that
// means another file in this issue is forgotten and not deleted.
func TestJiraLeavesPeoplesFiles(t *testing.T) {
	s := newJiraSend(t)
	s.text = "![shot](attachments/shot.png)"
	s.j.issues["PEN-1"] = []string{"yars-acme-F-001"}
	s.j.files = map[string][]jiraAtt{"PEN-1": {{ID: "900", Name: "F-001-shot.png"}, {ID: "901", Name: "notes.pdf"}, {ID: "902", Name: "F-001-shot.png"}}}
	s.mem.Add("F-001", db.SentFile{Name: "F-001-shot.png", SHA256: "aa", RemoteID: "901"})
	s.mem.Add("F-001", db.SentFile{Name: "F-001-shot.png", SHA256: "aa", RemoteID: "555"}) // deleted in Jira
	s.ok("first", jList+", "+jUpload)
	if s.mem.ids() != "1" {
		t.Errorf("remembered %s", s.mem.ids())
	}
	s.text = "no file"
	s.ok("second", jList+", "+jDelete+"1")
	s.has("second", "900:F-001-shot.png", "901:notes.pdf", "902:F-001-shot.png")
}

// A failed upload fails the finding and names the file. The issue and what
// went up are remembered: the next send adds the missing file alone.
func TestJiraUploadFails(t *testing.T) {
	s := newJiraSend(t)
	s.j.failUpload = "F-001-log.txt"
	res, _ := s.fails("refused", "jira F-001 upload of F-001-log.txt failed: HTTP 403 You do not have permission to create")
	if len(res.Items) != 1 || res.Items[0].Remote.ID != "PEN-1" || s.mem.ids() != "1" {
		t.Fatalf("items %+v, remembered %s", res.Items, s.mem.ids())
	}
	s.j.upCode = 413
	s.fails("too large", "HTTP 413", "larger than this Jira takes")
	s.j.failUpload = ""
	s.known = map[string]Remote{"F-001": res.Items[0].Remote}
	s.ok("again", jList+", "+jUpload)
	s.has("again", "1:F-001-shot.png", "2:F-001-log.txt")
	if s.j.n != 1 {
		t.Errorf("%d issues", s.j.n)
	}
}

// A file Jira refuses does not keep the others back: they go up, and a copy
// that was replaced or is not used any more is deleted, as it can hold what was
// masked since. The old copy of the refused file stays: the text shows it.
func TestJiraFailedUploadStopsNoOther(t *testing.T) {
	s := newJiraSend(t)
	s.files["attachments/old.txt"] = []byte("old\n")
	s.text = "![shot](attachments/shot.png) [old](attachments/old.txt) [log](attachments/log.txt)"
	s.ok("first", jList+", "+jUpload+", "+jUpload+", "+jUpload)
	s.files["attachments/log.txt"] = []byte("another log\n")
	s.files["attachments/shot.png"] = append(pngBytes(), 0)
	s.text = "![shot](attachments/shot.png) [log](attachments/log.txt)"
	s.j.failUpload = "F-001-shot.png"      // the first to go up
	for _, code := range []int{413, 403} { // the log is replaced, then nothing is left to do
		s.j.upCode = code
		_, calls := s.fails("one refused", "upload of F-001-shot.png failed: HTTP "+strconv.Itoa(code))
		want := jList + ", " + jUpload
		if code == 413 {
			want += ", " + jUpload + ", " + jDelete + "2, " + jDelete + "3"
		}
		if calls != want {
			t.Errorf("calls\n%s\nwant\n%s", calls, want)
		}
		s.has("one refused", "1:F-001-shot.png", "4:F-001-log.txt")
	}
	s.j.failUpload = ""
	s.ok("again", jList+", "+jUpload+", "+jDelete+"1")
}

// A Jira that takes no key or asks for a pause gets no further request, and one
// whose deletion is refused so gets no other deletion.
func TestJiraFilesStop(t *testing.T) {
	for _, code := range []int{401, 429} {
		s := newJiraSend(t)
		s.ok("first", jList+", "+jUpload+", "+jUpload)
		s.files["attachments/shot.png"] = append(pngBytes(), 0)
		s.text = "![shot](attachments/shot.png)"
		s.j.failUpload, s.j.upCode = "F-001-shot.png", code
		if _, calls := s.fails("an upload", "upload of F-001-shot.png failed: HTTP "+strconv.Itoa(code)); calls != jList+", "+jUpload {
			t.Errorf("%d to an upload: calls %s", code, calls)
		}
		s.text, s.j.delCode = "no file", code
		if _, calls := s.fails("a deletion", "delete of F-001-shot.png failed: HTTP "+strconv.Itoa(code)); calls != jList+", "+jDelete+"1" {
			t.Errorf("%d to a deletion: calls %s", code, calls)
		}
	}
}

// An upload that is not remembered is deleted again, also when its sender is
// gone: nobody would delete it later.
func TestJiraForgottenUploadIsDeleted(t *testing.T) {
	s := newJiraSend(t)
	s.mem.failAdd = true
	_, calls := s.fails("not stored", "upload of F-001-shot.png is not remembered: disk I/O error")
	if want := jList + ", " + jUpload + ", " + jDelete + "1"; calls != want {
		t.Errorf("calls %s", calls)
	}
	s.has("not stored")
	s.j.delCode = 403
	s.fails("not deleted either", "is not remembered: disk I/O error", "delete of F-001-shot.png failed: HTTP 403", "delete it in Jira")
	s.j.delCode, s.mem.failAdd, s.j.files = 0, false, nil

	s.text = "![shot](attachments/shot.png)"
	s.j.upAnswer = `[{"id":"3","filename":"F-001-shot (1).png"}]`
	s.fails("another name", "Jira named it F-001-shot (1).png")
	s.has("another name")
	if s.mem.ids() != "" {
		t.Errorf("remembered %s", s.mem.ids())
	}

	s.j.files = map[string][]jiraAtt{"PEN-1": {{ID: "8", Name: "F-001-shot.png"}}}
	s.j.upAnswer = ""
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := s.input()
	in.Files = cancelAdd{s.mem, cancel}
	if _, err := s.r.Run(ctx, s.e, in); err == nil {
		t.Error("a file that is not stored: no error")
	}
	s.has("the sender is gone", "8:F-001-shot.png")
}

// cancelAdd ends the send when a file is to be stored, which fails.
type cancelAdd struct {
	*memFiles
	cancel func()
}

func (c cancelAdd) Add(string, db.SentFile) error { c.cancel(); return errors.New("closed") }

// The id of an upload is read as a string or a number, and from the address of
// an answer without one. No id is an error and never stored.
func TestJiraUploadAnswer(t *testing.T) {
	for answer, want := range map[string]string{
		`[{"id":"1","filename":"F-001-shot.png"}]`:                                               "1",
		`[{"id":1,"filename":"F-001-shot.png"}]`:                                                 "1",
		`[{"filename":"F-001-shot.png","self":"https://j/rest/api/2/attachment/1"}]`:             "1",
		`[{"filename":"F-001-shot.png"},{"id":"1"}]`:                                             "1",
		`[{"filename":"F-001-shot.png"}]`:                                                        "",
		`[{"filename":"F-001-shot.png","self":"https://j/rest/api/2/attachment/x1"}]`:            "",
		`[{"id":"","filename":"F-001-shot.png"}]`:                                                "",
		`[{"id":"../issue/PEN-1","filename":"F-001-shot.png"}]`:                                  "",
		`[{"id":-1,"filename":"F-001-shot.png","self":"https://j/rest/api/2/attachment/1?x=2"}]`: "",
		`[]`:      "",
		`[{"id":`: "",
	} {
		s := newJiraSend(t)
		s.text = "![shot](attachments/shot.png)"
		s.j.upAnswer = answer
		_, _, err := s.run()
		if s.mem.ids() != want || (err == nil) != (want != "") {
			t.Errorf("%s: remembered %q, error %v", answer, s.mem.ids(), err)
		}
		if err != nil && !strings.Contains(err.Error(), "jira F-001 upload of F-001-shot.png: the answer ") {
			t.Errorf("%s: %v", answer, err)
		}
	}
}

// A copy Jira does not let go fails the finding: it can hold what was masked
// since. The others are deleted all the same. Once somebody deleted it in
// Jira, the next send passes.
func TestJiraRefusedDelete(t *testing.T) {
	s := newJiraSend(t)
	s.ok("first", jList+", "+jUpload+", "+jUpload)
	s.text = "no file"
	s.j.delCode = 403
	_, calls := s.fails("refused", "jira F-001 delete of F-001-shot.png failed: HTTP 403 You do not have permission", "; delete it in Jira, then send again")
	if want := jList + ", " + jDelete + "1, " + jDelete + "2"; calls != want || s.mem.ids() != "1 2" {
		t.Errorf("calls %s, remembered %s", calls, s.mem.ids())
	}
	s.j.files["PEN-1"] = nil
	s.ok("deleted there", jList)
	if s.mem.ids() != "" {
		t.Errorf("remembered %s", s.mem.ids())
	}
}

// A 404 to a deletion is no error when the file is gone, and one when the
// issue still lists it (attachments switched off).
func TestJiraDeleteNotFound(t *testing.T) {
	s := newJiraSend(t)
	s.text = "![shot](attachments/shot.png)"
	s.ok("first", jList+", "+jUpload)
	s.text = "no file"
	s.j.delCode = 404
	s.fails("still there", "delete of F-001-shot.png failed: HTTP 404", "delete it in Jira")
	if s.mem.ids() != "1" {
		t.Errorf("remembered %q", s.mem.ids())
	}
	s.j.onDelete = func() { s.j.files["PEN-1"] = nil } // by another send
	s.ok("gone meanwhile", jList+", "+jDelete+"1, "+jList)
	if s.mem.ids() != "" {
		t.Errorf("remembered %q", s.mem.ids())
	}
}

// A list that is cut off, missing or not understood changes nothing: read as
// an empty one, every file would go up again.
func TestJiraListNotUnderstood(t *testing.T) {
	s := newJiraSend(t)
	s.ok("first", jList+", "+jUpload+", "+jUpload)
	s.files["attachments/shot.png"] = append(pngBytes(), 0)
	for list, want := range map[string]string{
		`{"fields":{"attachment":[{"id":"1","filename":"F-0`: "can't be read",
		`{"fields":{}}`:                  "are attachments switched on in Jira?",
		`{"fields":{"attachment":null}}`: "are attachments switched on in Jira?",
		`{"fields":{"attachment":[{"filename":"F-001-shot.png"}]}}`: "a file has no id",
		`{"fields":{"attachment":{"id":"1"}}}`:                      "can't be read",
	} {
		s.j.list = list
		if _, calls := s.fails(list, "jira F-001 attachment list failed: ", want); calls != jList || s.mem.ids() != "1 2" {
			t.Errorf("%s: calls %s, remembered %s", list, calls, s.mem.ids())
		}
	}
	// Data Center's documentation shows a file without its id
	s.j.list = `{"fields":{"attachment":[{"self":"https://j/rest/api/2/attachment/1","filename":"F-001-shot.png"},{"id":2,"filename":"F-001-log.txt"}]}}`
	s.ok("ids from the address", jList+", "+jUpload+", "+jDelete+"1")
}

// Without knowing what was sent before, nothing is sent at all.
func TestJiraFilesNotRead(t *testing.T) {
	s := newJiraSend(t)
	s.mem.failList = true
	s.fails("not read", "jira F-001: the files sent before are not read: disk I/O error")
	if len(s.j.calls) != 0 {
		t.Errorf("calls %v", s.j.calls)
	}
}

// Evidence has a pointer in git, a small text file with the evidence's name.
// It is not the file and never goes to Jira; nor does text named as a picture.
func TestJiraSendsNoPointer(t *testing.T) {
	s := newJiraSend(t)
	pointer := store.Pointer{SHA256: strings.Repeat("a", 64), Size: 5}.Bytes()
	s.files = map[string][]byte{"attachments/cap.pcap": pointer, "attachments/big.png": pointer, "attachments/half.txt": pointer[:60], "attachments/svg.png": []byte("<svg/>")}
	s.text = "[cap.pcap](attachments/cap.pcap) ![big](attachments/big.png) [half](attachments/half.txt) ![svg](attachments/svg.png) ![no](attachments/gone.png)"
	s.ok("pointers", "")
	if d := s.description(); !strings.Contains(d, `{{cap.pcap}} \[image: big\] half ({{half.txt}}) \[image: svg\] \[image: no\]`) {
		t.Errorf("description:\n%s", d)
	}
}

// A file that no report shows, as it stands in a comment, in other raw HTML or
// in code, is not sent: nobody would see in the preview that it leaves.
func TestJiraSendsNoHiddenFile(t *testing.T) {
	for text, want := range map[string]string{
		"Fine.\n\n<!-- old: ![shot](attachments/shot.png) -->":                               "",
		"Fine <!-- [log](attachments/log.txt) --> so.":                                       "",
		"<!--\n\n![shot](attachments/shot.png)\n\n-->":                                       "",
		"<div>\n![shot](attachments/shot.png)\n</div>":                                       "",
		"Code:\n\n    ![shot](attachments/shot.png)":                                         "",
		"<details>\n\n![shot](attachments/shot.png)\n\n</details>":                           "1:F-001-shot.png",
		"<!-- ![shot](attachments/shot.png) -->\n\n[log](attachments/log.txt)":               "1:F-001-log.txt",
		"<!-- ![shot](attachments/shot.png) -->\n\n- a\n\n  ![shot](attachments/shot.png)\n": "1:F-001-shot.png",
	} {
		s := newJiraSend(t)
		s.text = text
		if _, _, err := s.run(); err != nil {
			t.Fatal(err)
		}
		s.has(text, strings.Fields(want)...)
		if want == "" && strings.Contains(s.description(), "F-001-") {
			t.Errorf("%q: the text names the file:\n%s", text, s.description())
		}
	}
}

// Without the key in the destination's file, or without a database, no file
// is sent and the text is as it always was.
func TestJiraWithoutFiles(t *testing.T) {
	s := newJiraSend(t)
	s.e.Jira.Attachments = false
	s.ok("off", "")
	off := s.description()
	if !strings.Contains(off, "\\[image: shot\\]\n\nSee log ({{log.txt}}).") {
		t.Errorf("description:\n%s", off)
	}
	in := s.input()
	in.Files = nil
	s.e.Jira.Attachments = true
	s.j.calls = nil
	if _, err := s.r.Run(context.Background(), s.e, in); err != nil {
		t.Fatal(err)
	}
	if last := s.j.calls[len(s.j.calls)-1]; last != "PUT /rest/api/2/issue/PEN-1" || s.description() != off {
		t.Errorf("without a database: %v\n%s", s.j.calls, s.description())
	}
}

// A WebP picture goes as PNG, and as it is where the text links it. Of two
// files that would have one name the second is not sent.
func TestJiraPictureTypes(t *testing.T) {
	webp, err := base64.StdEncoding.DecodeString("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")
	if err != nil {
		t.Fatal(err)
	}
	s := newJiraSend(t)
	s.files = map[string][]byte{"attachments/b.webp": webp, "attachments/b.webp.png": pngBytes()}
	s.text = "![b](attachments/b.webp) [raw](attachments/b.webp) ![other](attachments/b.webp.png) ![b again](attachments/b.webp)"
	s.ok("webp", jList+", "+jUpload+", "+jUpload)
	s.has("webp", "1:F-001-b.webp.png", "2:F-001-b.webp")
	a := s.j.files["PEN-1"]
	if _, err := png.Decode(bytes.NewReader(a[0].Data)); err != nil || a[0].Type != "image/png" || a[1].Type != "image/webp" || !bytes.Equal(a[1].Data, webp) {
		t.Errorf("sent as %s and %s: %v", a[0].Type, a[1].Type, err)
	}
	if d := s.description(); !strings.Contains(d, `!F-001-b.webp.png! [raw|^F-001-b.webp] \[image: other\] !F-001-b.webp.png!`) {
		t.Errorf("description:\n%s", d)
	}
}

// Each finding of a run has the files of its own issue.
func TestJiraFilesPerFinding(t *testing.T) {
	s := newJiraSend(t)
	in := input(t)
	for _, f := range in.Findings {
		f.SetSection("Impact", "![shot](attachments/shot.png)")
	}
	in.Attachment = func(f *finding.Finding, _ string) ([]byte, bool) { return append(pngBytes(), f.Meta.ID...), true }
	in.Files = s.mem
	if _, err := s.r.Run(context.Background(), s.e, in); err != nil {
		t.Fatal(err)
	}
	for key, id := range map[string]string{"PEN-1": "F-001", "PEN-2": "F-003", "PEN-3": "F-002"} {
		if a := s.j.files[key]; len(a) != 1 || a[0].Name != id+"-shot.png" || !bytes.HasSuffix(a[0].Data, []byte(id)) || len(s.mem.rows[id]) != 1 {
			t.Errorf("%s of %s: %+v, remembered %+v", key, id, a, s.mem.rows[id])
		}
	}
}

// A Jira at an address of its own whose old search is gone is asked at the new
// one. When neither is there no issue is made.
func TestJiraSearchMoved(t *testing.T) {
	r, e, j, _ := jiraSetup(t)
	j.cloud = true
	for _, want := range []string{"created", "updated"} {
		res, err := r.Run(context.Background(), e, oneFinding(t))
		if err != nil {
			t.Fatal(err)
		}
		if res.Items[0].Action != want || j.n != 1 {
			t.Fatalf("%s: %+v calls %v", want, res.Items, j.calls)
		}
	}
	// asked once: the next findings of the run go to the new one
	j.calls = nil
	if _, err := r.Run(context.Background(), e, input(t)); err != nil || count(j.calls, "GET /rest/api/2/search") != 1 || count(j.calls, "GET /rest/api/2/search/jql") != 3 {
		t.Errorf("three findings: %v, calls %v", err, j.calls)
	}
	j.noSearch, j.n = true, 0
	if _, err := r.Run(context.Background(), e, oneFinding(t)); err == nil || !strings.Contains(err.Error(), "HTTP 404") || j.n != 0 {
		t.Errorf("no search: %v, %d issues", err, j.n)
	}
}

// Only 404 and 410 send the search to the other address, and an answer that is
// not understood makes no second issue.
func TestJiraSearchNotUnderstood(t *testing.T) {
	r, e, j, _ := jiraSetup(t)
	j.issues["PEN-1"] = []string{"yars-acme-F-001"}
	j.noKey = true
	if _, err := r.Run(context.Background(), e, oneFinding(t)); err == nil || !strings.Contains(err.Error(), "gave no key") || j.n != 0 {
		t.Errorf("no key: %v, %d issues", err, j.n)
	}
	const noList = "the search's answer has no list of issues"
	for body, want := range map[string]string{
		`{"issues":[{"key":"PE`: "can't be read",
		"":                      "can't be read",
		`{"issues":{}}`:         "can't be read",
		`{}`:                    noList,
		`null`:                  noList,
		`{"issues":null}`:       noList,
		`{"warningMessages":["The value 'PEN' does not exist for the field 'project'."]}`: noList,
	} {
		e.Jira.BaseURL = answering(t, 200, "application/json", body)
		if _, err := r.Run(context.Background(), e, oneFinding(t)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// What Jira says in an answer that is taken for an error goes into the history,
// the page and the webhook: it is cut, and never has the key.
func TestJiraAnswerInErrors(t *testing.T) {
	long := "server" + strings.Repeat("A", 1<<20)
	for name, c := range map[string]struct{ upload, list, want string }{
		"the name of an upload":  {upload: `[{"id":"1","filename":"` + long + `"}]`, want: "Jira named it ***AAA"},
		"the id of an upload":    {upload: `[{"id":"` + long + `"}]`, want: "can't be read"},
		"an escaped id":          {upload: `[{"id":"\u0073erver"}]`, want: "can't be read"},
		"an id in the list":      {list: `{"fields":{"attachment":[{"id":"` + long + `"}]}}`, want: "can't be read"},
		"another form of a list": {list: `{"fields":{"attachment":"` + long + `"}}`, want: "can't be read"},
	} {
		s := newJiraSend(t)
		s.j.upAnswer, s.j.list = c.upload, c.list
		_, _, err := s.run()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %.400v", name, err)
			continue
		}
		if msg := err.Error(); len(msg) > 1000 || strings.Contains(msg, "server") || strings.Contains(msg, `\u0073erver`) {
			t.Errorf("%s: %d bytes: %.400s", name, len(msg), msg)
		}
	}
}

// The key of a destination's file: off without it, and not written while it
// is off, as 1.0 refuses a file that has it.
func TestLoadJiraAttachments(t *testing.T) {
	const file = "type: jira\njira:\n  base_url: https://j.example.com\n  project: SEC\n  user_env: JIRA_USER\n  token_env: JIRA_TOKEN\n"
	for line, want := range map[string]bool{"": false, "  attachments: false\n": false, "  attachments: true\n": true} {
		e, err := Parse("j.yaml", []byte(file+line))
		if err != nil || e.Jira.Attachments != want {
			t.Fatalf("%q: %+v %v", line, e.Jira, err)
		}
		b, err := yaml.Marshal(e)
		if err != nil || strings.Contains(string(b), "attachments") != want {
			t.Errorf("%q written as\n%s%v", line, b, err)
		}
	}
	if _, err := Parse("j.yaml", []byte(file+"  attachment: true\n")); err == nil {
		t.Error("a key that is none was taken")
	}
	on, _ := Parse("j.yaml", []byte(file+"  attachments: true\n"))
	off, _ := Parse("j.yaml", []byte(file))
	if NeedsAdmin(&off, on) || NeedsAdmin(&on, off) {
		t.Error("the key is an admin's")
	}
}
