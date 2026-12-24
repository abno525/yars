package web

import (
	"archive/zip"
	"bytes"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/seal"
)

// upPart is one file of the Restore form. A browser sends a field without a
// chosen file as a part with an empty name.
type upPart struct {
	field, name string
	data        []byte
}

func restoreForm(t *testing.T, parts ...upPart) (body []byte, contentType string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		w, err := mw.CreateFormFile(p.field, p.name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(p.data)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

// restoreParts posts the Restore form with these parts, in this order.
func (e *env) restoreParts(t *testing.T, user string, parts ...upPart) *httptest.ResponseRecorder {
	t.Helper()
	body, ct := restoreForm(t, parts...)
	req := httptest.NewRequest("POST", "/admin/system/restore", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks[user]})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// sealFor encrypts data to the key.
func sealFor(t *testing.T, data []byte, k seal.Identity) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := seal.NewWriter(&buf, []seal.Recipient{k.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// keyFile is a backup key file as yars keygen lays it out.
func keyFile(k seal.Identity) []byte {
	return []byte("# public key: " + k.Recipient().String() + "\n" + k.Secret() + "\n")
}

// restorePanel is the Restore panel of a page.
func restorePanel(t *testing.T, page string) string {
	t.Helper()
	p := between(page, `<form class="panel sys" id="restore"`, "</form>")
	if p == "" {
		t.Fatal("the page has no Restore panel")
	}
	return p
}

// beside lists the folder the data folder is in.
func (e *env) beside(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Dir(e.dir))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range ents {
		names = append(names, n.Name())
	}
	return names
}

// An encrypted backup restores with its key, whichever of the two comes
// first; a plain one restores with and without a key.
func TestRestoreUploadSealed(t *testing.T) {
	ids, _ := sealKeys(t, 2)
	for name, parts := range map[string]func(plain []byte) []upPart{
		"the key first": func(z []byte) []upPart {
			return []upPart{{"backupkey", "k.txt", keyFile(ids[0])}, {"backup", "b.zip.age", sealFor(t, z, ids[0])}}
		},
		"the backup first": func(z []byte) []upPart {
			return []upPart{{"backup", "b.zip", sealFor(t, z, ids[0])}, {"backupkey", "k.txt", keyFile(ids[0])}}
		},
		"a file of two keys": func(z []byte) []upPart {
			return []upPart{{"backupkey", "k.txt", slices.Concat(keyFile(ids[1]), keyFile(ids[0]))}, {"backup", "b.zip.age", sealFor(t, z, ids[0])}}
		},
		"plain, with a key": func(z []byte) []upPart {
			return []upPart{{"backupkey", "k.txt", keyFile(ids[0])}, {"backup", "b.zip", z}}
		},
		"plain, no key chosen": func(z []byte) []upPart {
			return []upPart{{"backupkey", "", nil}, {"backup", "b.zip", z}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupSerial(t)
			z := e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil).Body.Bytes()
			before := e.beside(t)
			rec := e.restoreParts(t, "dora", parts(z)...)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/system#restore" {
				t.Fatalf("restore %d:\n%s", rec.Code, restorePanel(t, rec.Body.String()))
			}
			dirs := e.restored(t)
			if len(dirs) != 1 {
				t.Fatalf("restored folders %v", dirs)
			}
			if _, err := gitrepo.Open(dirs[0]); err != nil {
				t.Fatalf("the restored folder is no repository: %v", err)
			}
			if after := e.beside(t); len(after) != len(before)+1 {
				t.Errorf("beside the data folder: %v, before %v", after, before)
			}
			p := restorePanel(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String())
			wantAll(t, "the panel", p, `<code id="restore-cmd" title="yars serve --data `+dirs[0]+`">`,
				`<span class="sl">Engagements</span><span class="sv">1</span>`, `<span class="sl">Findings</span><span class="sv">1</span>`)
			if l, _, _ := e.srv.Store.DB().AuditQuery(db.AuditFilter{Action: "restore.upload", Limit: 5}); len(l) != 1 || l[0].Target != dirs[0] || l[0].Detail != "" {
				t.Errorf("audit %+v", l)
			}
		})
	}
}

// restoreFocus is the file field of the panel that takes the focus.
func restoreFocus(t *testing.T, panel string) string {
	t.Helper()
	focus := ""
	for _, in := range strings.Split(panel, "<input ")[1:] {
		if in = in[:strings.Index(in, ">")]; strings.Contains(in, " autofocus") {
			focus += between(in, `name="`, `" `)
		}
	}
	return strings.ReplaceAll(focus, `name="`, "")
}

// Each refusal says what to do in the panel's slot, at the field it is about,
// and leaves nothing beside the data folder.
func TestRestoreUploadSealedRefused(t *testing.T) {
	e := setupSerial(t)
	ids, _ := sealKeys(t, 2)
	z := e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil).Body.Bytes()
	enc, key := sealFor(t, z, ids[0]), upPart{"backupkey", "k.txt", keyFile(ids[0])}
	changed := bytes.Clone(enc)
	changed[len(changed)/2] ^= 1
	newer := sealFor(t, newerBackup(t), ids[0])
	backup := func(b []byte) upPart { return upPart{"backup", "b.zip.age", b} }
	keyed := func(b string) upPart { return upPart{"backupkey", "k.txt", []byte(b)} }
	before := e.beside(t)
	cases := []struct {
		name  string
		parts []upPart
		want  string
		focus string
	}{
		{"no key", []upPart{backup(enc)}, "the backup is encrypted: choose its key", "backupkey"},
		{"no key chosen", []upPart{{"backupkey", "", nil}, backup(enc)}, "the backup is encrypted: choose its key", "backupkey"},
		{"no key in the file", []upPart{keyed("hello"), backup(enc)}, "not a backup key", "backupkey"},
		{"comments only", []upPart{keyed("# none\n"), backup(enc)}, "not a backup key", "backupkey"},
		{"an empty key file", []upPart{keyed(""), backup(enc)}, "not a backup key", "backupkey"},
		{"the public key", []upPart{keyed(ids[0].Recipient().String()), backup(enc)}, "not a backup key", "backupkey"},
		{"a bad key after the backup", []upPart{backup(enc), keyed("hello")}, "not a backup key", "backupkey"},
		{"a bad key and a plain backup", []upPart{keyed("hello"), backup(z)}, "not a backup key", "backupkey"},
		{"another key", []upPart{keyed(string(keyFile(ids[1]))), backup(enc)}, "wrong key, or the backup is damaged", "backupkey"},
		{"cut short", []upPart{key, backup(enc[:len(enc)-10])}, "the backup is cut short or changed", "backup"},
		{"one bit changed", []upPart{key, backup(changed)}, "the backup is cut short or changed", "backup"},
		{"not a backup", []upPart{key, backup([]byte("hello"))}, "not a ZIP file", "backup"},
		{"no ZIP inside", []upPart{key, backup(sealFor(t, []byte("hello"), ids[0]))}, "not a ZIP file", "backup"},
		{"a newer YARS inside", []upPart{key, backup(newer)}, "backup from a newer YARS", "backup"},
		{"the key alone", []upPart{key}, "choose a backup file", "backup"},
		{"two backups", []upPart{key, backup(enc), backup(enc)}, "more than one backup file", "backup"},
		{"two key files", []upPart{key, key, backup(enc)}, "more than one key file", "backupkey"},
	}
	for _, c := range cases {
		rec := e.restoreParts(t, "dora", c.parts...)
		p := restorePanel(t, rec.Body.String())
		if msg := between(p, `<span class="pstate error" title="`, `">`); rec.Code != http.StatusBadRequest || !strings.HasPrefix(strings.TrimPrefix(msg, `<span class="pstate error" title="`), c.want) {
			t.Errorf("%s: %d %s", c.name, rec.Code, msg)
		}
		if f := restoreFocus(t, p); f != c.focus {
			t.Errorf("%s: the focus is on %q, not %q", c.name, f, c.focus)
		}
		if after := e.beside(t); !slices.Equal(after, before) {
			t.Fatalf("%s: beside the data folder: %v, before %v", c.name, after, before)
		}
	}
	if n := len(e.log.With("restore: an uploaded backup is refused")); n != len(cases)-1 { // "choose a backup file": there was none
		t.Errorf("%d lines for %d refusals:\n%s", n, len(cases), e.log.Text())
	}
	if l, _, _ := e.srv.Store.DB().AuditQuery(db.AuditFilter{Action: "restore.upload", Limit: 1}); len(l) != 0 {
		t.Errorf("audit %+v", l)
	}
}

// The uploaded secret key is in memory only: no file under the data folder's
// parent (the temporary folder is there too), log line, audit row or page has
// it, or the name of its file.
func TestRestoreUploadKeyNowhere(t *testing.T) {
	e := setupSerial(t)
	t.Setenv("TMPDIR", t.TempDir())
	ids, _ := sealKeys(t, 2)
	z := e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil).Body.Bytes()
	enc := sealFor(t, z, ids[0])
	const comment, name = "zqcomment8d1", "zqkeyfile8d1"
	// just under the limit: a form parser that keeps little in memory would
	// put this one in a file
	file := func(k seal.Identity) []byte {
		b := slices.Concat([]byte("# "+comment+"\n"), keyFile(k))
		return append(b, bytes.Repeat([]byte("#\n"), (seal.MaxKeyFile-len(b))/2)...)
	}
	var marks [][]byte
	for _, m := range []string{comment, name, ids[0].Secret()[20:60], ids[1].Secret()[20:60]} {
		marks = append(marks, []byte(m))
	}
	clean := func(when, what string, b []byte) {
		t.Helper()
		for i, m := range marks {
			if bytes.Contains(bytes.ToLower(b), bytes.ToLower(m)) {
				t.Errorf("%s: %s holds mark %d of the key file", when, what, i)
			}
		}
	}
	for _, c := range []struct {
		when string
		key  []byte
		code int
	}{
		{"a wrong key", file(ids[1]), http.StatusBadRequest},
		{"a key file with a bad line", append(keyFile(ids[0]), comment...), http.StatusBadRequest},
		{"a restore", file(ids[0]), http.StatusSeeOther},
	} {
		rec := e.restoreParts(t, "dora", upPart{"backupkey", name, c.key}, upPart{"backup", "b.zip.age", enc})
		if rec.Code != c.code {
			t.Fatalf("%s: %d\n%s", c.when, rec.Code, restorePanel(t, rec.Body.String()))
		}
		clean(c.when, "the answer", rec.Body.Bytes())
		clean(c.when, "the next page", e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.Bytes())
		clean(c.when, "the log", []byte(e.log.Text()))
		l, err := e.srv.Store.DB().AuditLog(100)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range l {
			clean(c.when, "the audit row "+a.Action, []byte(a.Target+" "+a.Detail))
		}
		files := 0
		err = filepath.WalkDir(filepath.Dir(e.dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			files++
			b, err := os.ReadFile(p)
			clean(c.when, p, b)
			return err
		})
		if err != nil || files == 0 {
			t.Fatalf("%s: %d files read: %v", c.when, files, err)
		}
	}
}

// A key file has at most 64 KiB; one byte more is refused, however good the
// key in it.
func TestRestoreUploadKeyTooLarge(t *testing.T) {
	e := setupSerial(t)
	ids, _ := sealKeys(t, 1)
	enc := sealFor(t, e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil).Body.Bytes(), ids[0])
	file := func(n int) upPart {
		k := keyFile(ids[0])
		return upPart{"backupkey", "k.txt", append(k, bytes.Repeat([]byte("\n"), n-len(k))...)}
	}
	rec := e.restoreParts(t, "dora", file(64<<10+1), upPart{"backup", "b.zip.age", enc})
	if p := restorePanel(t, rec.Body.String()); rec.Code != http.StatusBadRequest || !strings.Contains(p, ">not a backup key</span>") || restoreFocus(t, p) != "backupkey" {
		t.Errorf("64 KiB and a byte: %d\n%s", rec.Code, p)
	}
	if rec := e.restoreParts(t, "dora", file(64<<10), upPart{"backup", "b.zip.age", enc}); rec.Code != http.StatusSeeOther {
		t.Errorf("64 KiB: %d\n%s", rec.Code, restorePanel(t, rec.Body.String()))
	}
}

// partway calls at once, when half of the body is sent, and counts what is.
type partway struct {
	r    *bytes.Reader
	half int64
	at   func()
}

func (p *partway) Read(b []byte) (int, error) {
	if p.at != nil && int64(p.r.Len()) < p.half {
		p.at()
		p.at = nil
	}
	return p.r.Read(b[:min(len(b), 64<<10)])
}

// A bad key arrives before the backup. The answer waits until the backup is
// read, or the browser would show a broken connection in place of the page;
// nothing of that backup is written.
func TestRestoreUploadBadKeyAnswersThePage(t *testing.T) {
	e := setupSerial(t)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	// more than the buffers of a connection hold
	body, ct := restoreForm(t, upPart{"backupkey", "k.txt", []byte("hello")}, upPart{"backup", "b.zip.age", noise(16 << 20)})
	before := e.beside(t)
	var during []string
	sent := &partway{r: bytes.NewReader(body), half: int64(len(body) / 2), at: func() { during = e.beside(t) }}
	req, err := http.NewRequest("POST", srv.URL+"/admin/system/restore", io.NopCloser(sent))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", ct)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["dora"]})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("a broken connection: %v", err)
	}
	defer resp.Body.Close()
	page, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusBadRequest || !strings.Contains(restorePanel(t, string(page)), ">not a backup key</span>") {
		t.Fatalf("answer %d %v", resp.StatusCode, err)
	}
	if n := sent.r.Len(); n != 0 {
		t.Errorf("the answer came with %d bytes of the upload unread", n)
	}
	if !slices.Equal(during, before) || !slices.Equal(e.beside(t), before) {
		t.Errorf("beside the data folder: %v while it is sent, %v after, before %v", during, e.beside(t), before)
	}
}

// Backup key stands before Backup, in the body of the panel. A refusal changes
// the text of the slot and the focus alone: nothing moves.
func TestRestorePanelLayout(t *testing.T) {
	e := setup(t)
	before := restorePanel(t, e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String())
	wantAll(t, "the panel", before,
		`<div class="actions"><span class="pstate error" title=""></span><button class="btn primary sm w128">Restore</button></div>`,
		`<label class="sfield"><span class="sl">Backup key</span><input class="restorefile" type="file" name="backupkey"></label>`,
		`<label class="sfield"><span class="sl">Backup</span><input class="restorefile" type="file" name="backup" accept=".zip,.age" required></label>`)
	if k, b := strings.Index(before, `name="backupkey"`), strings.Index(before, `name="backup"`); k > b || strings.Count(before, "<input") != 2 {
		t.Errorf("the fields of the panel:\n%s", before)
	}
	for _, c := range []struct {
		part upPart
		msg  string
	}{
		{upPart{"backupkey", "k.txt", []byte("x")}, "not a backup key"},
		{upPart{"backup", "b.zip", []byte("x")}, "not a ZIP file"},
	} {
		after := restorePanel(t, e.restoreParts(t, "dora", c.part).Body.String())
		if strings.Count(after, c.msg) != 2 || strings.Count(after, " autofocus") != 1 || restoreFocus(t, after) != c.part.field {
			t.Fatalf("%s: the refused panel:\n%s", c.msg, after)
		}
		if got := strings.Replace(strings.ReplaceAll(after, c.msg, ""), " autofocus", "", 1); got != before {
			t.Errorf("%s: refused:\n%s\nbefore:\n%s", c.msg, got, before)
		}
		noInline(t, "the panel", after)
	}
}

// The simple workflow restores an encrypted backup too; only an admin does,
// with a key or without.
func TestRestoreUploadSealedSimple(t *testing.T) {
	e := setupSimpleSerial(t)
	ids, _ := sealKeys(t, 1)
	enc := sealFor(t, e.do(t, "anna", "POST", "/admin/system/backup", url.Values{}, nil).Body.Bytes(), ids[0])
	parts := []upPart{{"backupkey", "k.txt", keyFile(ids[0])}, {"backup", "b.zip.age", enc}}
	if rec := e.restoreParts(t, "ben", parts...); rec.Code != http.StatusForbidden || len(e.restored(t)) != 0 {
		t.Errorf("ben: %d", rec.Code)
	}
	if rec := e.restoreParts(t, "anna", parts...); rec.Code != http.StatusSeeOther || len(e.restored(t)) != 1 {
		t.Errorf("anna: %d", rec.Code)
	}
}

// An upload that ends before its form does is refused, whatever of the
// backup has arrived.
func TestRestoreUploadCutForm(t *testing.T) {
	e := setupSerial(t)
	var z bytes.Buffer
	zip.NewWriter(&z).Close()
	body, ct := restoreForm(t, upPart{"backup", "b.zip", z.Bytes()}, upPart{"backupkey", "k.txt", []byte("hello")})
	before := e.beside(t)
	for _, n := range []int{len(body) - 4, bytes.Index(body, []byte("hello")), bytes.Index(body, []byte("PK")) + 3} {
		req := httptest.NewRequest("POST", "/admin/system/restore", bytes.NewReader(body[:n]))
		req.Header.Set("Content-Type", ct)
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["dora"]})
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if p := restorePanel(t, rec.Body.String()); rec.Code != http.StatusBadRequest || strings.Contains(p, "not a ") {
			t.Errorf("cut at %d of %d: %d\n%s", n, len(body), rec.Code, p)
		}
		if after := e.beside(t); !slices.Equal(after, before) {
			t.Fatalf("beside the data folder: %v, before %v", after, before)
		}
	}
}
