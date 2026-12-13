package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// pngBytes is a PNG picture of 2 x 2 pixels.
func pngBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// webpOne is a lossless WebP picture of one pixel, in base64.
const webpOne = "UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA=="

// pdfOne is the start of a PDF, in base64: a file kept outside git.
var pdfOne = b64([]byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n"))

// held lists the files in the engagement's evidence folder.
func (f *fx) held() []string {
	f.t.Helper()
	es, err := os.ReadDir(filepath.Join(f.dir, ".yars", "evidence", "acme"))
	if err != nil && !os.IsNotExist(err) {
		f.t.Fatal(err)
	}
	names := []string{}
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// upload is add_attachment's arguments for F-001.
func upload(name, content string) map[string]any {
	return map[string]any{"engagement": "acme", "finding": "F-001", "name": name, "content": content}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// add_attachment stores one file as the website's upload does: the same
// name rules, a free name for one that is taken, BMP and WebP as PNG, a
// commit each, and the answer names the stored file and its Markdown. What
// the website refuses it refuses with the store's words; content longer
// than the base64 of 10 MB is refused before it is decoded.
func TestAddAttachment(t *testing.T) {
	f := newFx(t)
	var tl struct {
		Result struct {
			Tools []struct{ Name, Description string }
		}
	}
	b, _ := json.Marshal(f.rpc(alice, "tools/list", map[string]any{}))
	json.Unmarshal(b, &tl)
	desc := ""
	for _, x := range tl.Result.Tools {
		if x.Name == "add_attachment" {
			desc = x.Description
		}
	}
	// all an agent knows before it sends a file: no type of it is redacted
	if want := "The file is stored as it is sent: it is not redacted (the website opens Redact first for an image or a text file), so take secrets out of it before."; !strings.Contains(desc, want) {
		t.Fatalf("tools/list, add_attachment: %q lacks %q", desc, want)
	}
	pic := pngBytes(t)
	for _, c := range []struct{ name, content, answer string }{
		{"shot.png", b64(pic), `{"ok":true,"name":"shot.png","markdown":"![shot.png](attachments/shot.png)"}`},
		{"shot.png", b64(pic), `{"ok":true,"name":"shot-2.png","markdown":"![shot-2.png](attachments/shot-2.png)"}`},
		{"../../request log.txt", b64([]byte("GET / HTTP/1.1\n")), `{"ok":true,"name":"request-log.txt","markdown":"[request-log.txt](attachments/request-log.txt)"}`},
		{"pic.webp", webpOne, `{"ok":true,"name":"pic.png","markdown":"![pic.png](attachments/pic.png)"}`},
		{"report.pdf", pdfOne, `{"ok":true,"name":"report.pdf","markdown":"[report.pdf](attachments/report.pdf)"}`},
	} {
		got := f.ok(alice, "add_attachment", upload(c.name, c.content))
		if got != c.answer {
			t.Fatalf("%s: %s, want %s", c.name, got, c.answer)
		}
		var a struct{ Name string }
		json.Unmarshal([]byte(got), &a)
		if commit := f.lastCommit(); commit != "alice|F-001: attach "+a.Name {
			t.Fatalf("commit %q", commit)
		}
	}
	head := f.lastCommit()
	tooLong := strings.Repeat("!", base64.StdEncoding.EncodedLen(store.MaxAttachment)+1) // no base64 either: the size is said first
	for _, c := range []struct{ name, content, says string }{
		{"tool.pdf", b64([]byte("\x7fELF\x02\x01\x01\x00\x00")), "only images, text, PDF, pcap, ZIP and video files can be attached"},
		{"x.png", "not base64!", "content must be the file in standard base64"},
		{"big.png", tooLong, "larger than 10 MB"},
	} {
		out, isErr := f.call(alice, "add_attachment", upload(c.name, c.content))
		if m := object(t, "add_attachment", out); !isErr || m["code"] != "invalid" || !strings.Contains(m["message"].(string), c.says) {
			t.Errorf("%s: %s", c.name, out)
		}
	}
	if f.lastCommit() != head {
		t.Fatal("a refused file was committed")
	}
	if out := f.ok(alice, "list_attachments", map[string]any{"engagement": "acme", "finding": "F-001"}); strings.Count(out, `"name"`) != 5 {
		t.Fatalf("list_attachments %s", out)
	}
}

// An upload retried with its idempotency_key after a lost answer gets the
// first answer again and stores no second file (no shot-2.png); the key with
// other content is refused and stores nothing.
func TestAddAttachmentKey(t *testing.T) {
	f, one, _ := keyFx(t)
	file := upload("shot.png", b64(pngBytes(t)))
	file["idempotency_key"] = "upload-1"
	first, isErr := f.wireTok(alice, one, "add_attachment", file)
	if isErr || !strings.Contains(first, `"name":"shot.png"`) {
		t.Fatal(first)
	}
	head := f.lastCommit()
	if again, isErr := f.wireTok(alice, one, "add_attachment", file); isErr || again != first {
		t.Fatalf("a retry: %s (first %s)", again, first)
	}
	other := upload("shot.png", b64([]byte("GET / HTTP/1.1\n")))
	other["idempotency_key"] = "upload-1"
	if out, isErr := f.wireTok(alice, one, "add_attachment", other); !isErr || !strings.Contains(out, `"code":"invalid"`) {
		t.Fatalf("the key with other content: %s", out)
	}
	if f.lastCommit() != head {
		t.Fatalf("a second commit: %s", f.lastCommit())
	}
	if out := f.ok(alice, "list_attachments", map[string]any{"engagement": "acme", "finding": "F-001"}); strings.Count(out, `"name"`) != 1 {
		t.Fatalf("list_attachments %s", out)
	}
}

// A retried upload of a file kept outside git stores one pointer and one
// file of bytes.
func TestAddAttachmentKeyEvidence(t *testing.T) {
	f, one, _ := keyFx(t)
	file := upload("report.pdf", pdfOne)
	file["idempotency_key"] = "upload-1"
	first, isErr := f.wireTok(alice, one, "add_attachment", file)
	if isErr || !strings.Contains(first, `"name":"report.pdf"`) {
		t.Fatal(first)
	}
	head := f.lastCommit()
	if again, isErr := f.wireTok(alice, one, "add_attachment", file); isErr || again != first || f.lastCommit() != head {
		t.Fatalf("a retry: %s (first %s), commit %s", again, first, f.lastCommit())
	}
	out := f.ok(alice, "list_attachments", f001())
	if strings.Count(out, `"name"`) != 1 || len(f.held()) != 1 {
		t.Fatalf("list_attachments %s, files %v", out, f.held())
	}
}

// list_attachments names a file kept outside git as evidence, with the size
// and the hash of its bytes, and says whether a director purged them; a
// file in git has neither field.
func TestListAttachmentsEvidence(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "add_attachment", upload("notes.txt", b64([]byte("hello"))))
	f.ok(alice, "add_attachment", upload("report.pdf", pdfOne))
	data, _ := base64.StdEncoding.DecodeString(pdfOne)
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	want := func(purged bool) {
		t.Helper()
		var as []map[string]any
		itemsOf(t, f.ok(alice, "list_attachments", f001()), &as)
		if len(as) != 2 || as[0]["name"] != "notes.txt" || as[1]["name"] != "report.pdf" {
			t.Fatalf("%v", as)
		}
		if _, has := as[0]["purged"]; has || as[0]["type"] != "file" || as[0]["sha256"] != nil {
			t.Errorf("the text: %v", as[0])
		}
		if a := as[1]; a["type"] != "evidence" || a["sha256"] != sum || a["size"] != float64(len(data)) || a["purged"] != purged {
			t.Errorf("the PDF: %v, want purged %v", a, purged)
		}
	}
	want(false)
	if err := f.s.Store.PurgeEvidence("acme", "F-001-sql-injection", "report.pdf", dora); err != nil {
		t.Fatal(err)
	}
	want(true)
}

// A clone holds pointers, not the bytes: evidence is added on the server
// only, an image still goes into the clone, and the listing does not say
// purged of bytes it cannot know about.
func TestEvidenceOnClone(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "add_attachment", upload("report.pdf", pdfOne))
	files := f.held()
	c := cloneOf(t, f)
	out, isErr := c.call(alice, "add_attachment", upload("cap.zip", b64([]byte("PK\x03\x04\x14\x00\x00\x00"))))
	if m := object(t, "add_attachment", out); !isErr || m["code"] != "no_database" {
		t.Fatalf("evidence on a clone: %s", out)
	}
	if got := f.held(); !slices.Equal(got, files) {
		t.Fatalf("files %v, then %v", files, got)
	}
	c.ok(alice, "add_attachment", upload("shot.png", b64(pngBytes(t))))
	out = c.ok(alice, "list_attachments", f001())
	if !strings.Contains(out, `"type":"evidence"`) || !strings.Contains(out, `"sha256"`) || !strings.Contains(out, `"shot.png"`) || strings.Contains(out, `"purged"`) {
		t.Fatalf("list_attachments on a clone: %s", out)
	}
}

// A file near 10 MB fits the request: over HTTP the body may then pass the
// 2 MiB of any other call (which still gets 413), and over stdio the line
// the 8 MiB it had.
func TestAddAttachmentRequestSize(t *testing.T) {
	f := newFx(t)
	srv, tk, _ := f.httpServer(t)
	d := f.s.Store.DB()
	d.AddUser(alice)
	tok, _, err := tk.Create("alice", "alice", db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	// a text file of 10 MB less a little: about 13.3 MiB of base64
	big := b64(bytes.Repeat([]byte("GET /index.html HTTP/1.1\n"), (store.MaxAttachment-1024)/25))
	call := func(tool string, args map[string]any) string {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
		return string(b)
	}
	if c, body := post(t, srv.URL, tok, call("add_attachment", upload("big.txt", big))); c != 200 || !strings.Contains(body, `\"name\":\"big.txt\"`) {
		t.Fatalf("a file near 10 MB over HTTP: %d %.300s", c, body)
	}
	section := map[string]any{"engagement": "acme", "finding": "F-001", "section": "Impact", "body": strings.Repeat("x", 3<<20)}
	if c, _ := post(t, srv.URL, tok, call("update_section", section)); c != 413 {
		t.Fatalf("a 3 MiB section: %d", c)
	}
	// the tool's name decides, as the server reads it (the last of two)
	twice := strings.Replace(call("update_section", section), `"name":"update_section"`, `"name":"add_attachment","name":"update_section"`, 1)
	if c, _ := post(t, srv.URL, tok, twice); c != 413 {
		t.Fatalf("a 3 MiB section named twice: %d", c)
	}
	if c, _ := post(t, srv.URL, tok, call("add_attachment", upload("bigger.txt", big+strings.Repeat("A", 2<<20)))); c != 413 {
		t.Fatalf("past the upload's cap: %d", c)
	}
	// stdio: one line of about 13.3 MiB
	line := call("add_attachment", upload("stdio.txt", big))
	var out bytes.Buffer
	if err := f.s.ServeStdio(context.Background(), alice, strings.NewReader(line+"\n"), &out); err != nil || !strings.Contains(out.String(), `\"name\":\"stdio.txt\"`) {
		t.Fatalf("stdio: %v %.300s", err, out.String())
	}
}

// The upload asks what the website asks: the token's edit action and
// engagements, the team, the archive, the account's right to edit the
// finding; in verification it drops the sign-offs, as the website's does.
func TestAddAttachmentRights(t *testing.T) {
	uploadRights(t, upload("shot.png", b64(pngBytes(t))))
}

// A file kept outside git asks the same, and a refused one leaves no bytes
// on the server.
func TestAddAttachmentEvidenceRights(t *testing.T) {
	uploadRights(t, upload("report.pdf", pdfOne))
}

func uploadRights(t *testing.T, file map[string]any) {
	t.Helper()
	f := stateFx(t, "cleared")
	if out := f.ok(alice, "add_attachment", file); !strings.Contains(out, `"name":"`+file["name"].(string)+`"`) {
		t.Fatal(out)
	}
	if out := f.ok(alice, "read_finding", map[string]any{"engagement": "acme", "finding": "F-001"}); !strings.Contains(out, `"cleared_by":[]`) {
		t.Fatalf("the sign-off stayed:\n%s", out)
	}
	cases := []struct {
		name string
		u    config.User
		tok  *db.TokenInfo
		prep func(f *fx)
		code string
	}{
		{"read token", alice, &db.TokenInfo{Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}}, nil, "not_allowed"},
		{"comment token", alice, &db.TokenInfo{Kind: db.TokenMCP, Scopes: []string{"comment", "create"}}, nil, "not_allowed"},
		{"another engagement's token", alice, &db.TokenInfo{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}, Engagements: []string{"beta"}}, nil, "not_allowed"},
		{"off the team", pen2, nil, func(f *fx) { f.s.Store.DB().RemoveMember("acme", "pen2") }, "not_found"},
		{"archived", alice, nil, func(f *fx) { f.s.Store.Archive("acme", dora) }, "archived"},
	}
	for _, c := range cases {
		f := newFx(t)
		if c.prep != nil {
			c.prep(f)
		}
		var out string
		var isErr bool
		if c.tok != nil {
			out, isErr = f.callTok(c.u, *c.tok, "add_attachment", file)
		} else {
			out, isErr = f.call(c.u, "add_attachment", file)
		}
		if m := object(t, c.name, out); !isErr || m["code"] != c.code {
			t.Errorf("%s: %s", c.name, out)
		}
		if got := f.held(); len(got) != 0 {
			t.Errorf("%s: a refused file left %v", c.name, got)
		}
	}
	// a complete finding: only a director edits it
	f = stateFx(t, "complete")
	if out, isErr := f.call(alice, "add_attachment", file); !isErr || !strings.Contains(out, "not_allowed") || len(f.held()) != 0 {
		t.Errorf("a pentester on a complete finding: %s, files %v", out, f.held())
	}
	if out, isErr := f.call(dora, "add_attachment", file); isErr {
		t.Errorf("a director on a complete finding: %s", out)
	}
}
