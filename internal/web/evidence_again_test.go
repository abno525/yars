package web

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

// meanwhile is a place in an upload's body, not a byte of it: do runs once
// the server has read all that stands before it.
type meanwhile struct{ do func() }

func (m meanwhile) Read([]byte) (int, error) {
	m.do()
	return 0, io.EOF
}

// The team, the archive and the right to edit are asked before any of the
// file is read: a right that comes with the body is too late. The next upload
// has it.
func TestUploadAsksBeforeTheFile(t *testing.T) {
	for _, c := range []struct {
		name, user  string
		take, grant func(*testing.T, *env) error
		code        int
		words       string
	}{
		{"off the team", "alice",
			func(_ *testing.T, e *env) error { return e.srv.Store.RemoveMember("acme", "alice", wDora) },
			func(_ *testing.T, e *env) error { return e.srv.Store.AddMembers("acme", []string{"alice"}, wDora) },
			http.StatusNotFound, "not found"},
		{"archived", "dora",
			func(_ *testing.T, e *env) error { return e.srv.Store.Archive("acme", wDora) },
			func(_ *testing.T, e *env) error { return e.srv.Store.Unarchive("acme", wDora) },
			http.StatusForbidden, "archived"},
		{"complete", "alice",
			func(t *testing.T, e *env) error { e.toComplete(t); return nil },
			func(_ *testing.T, e *env) error { return e.srv.Store.DB().SetRole("alice", "director") },
			http.StatusForbidden, "only a director or a lead can edit it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			if err := c.take(t, e); err != nil {
				t.Fatal(err)
			}
			given := false
			grant := func() {
				if given {
					return
				}
				given = true
				if err := c.grant(t, e); err != nil {
					t.Error(err)
				}
			}
			body, ct := uploadForm(t, "", "cap.pcap", fileWith(pcapHead, 5000))
			rec := httptest.NewRecorder()
			e.h.ServeHTTP(rec, e.uploadReq(c.user, ct, io.MultiReader(meanwhile{grant}, bytes.NewReader(body))))
			if b := rec.Body.String(); rec.Code != c.code || !strings.Contains(b, c.words) {
				t.Errorf("%d %.300s", rec.Code, b)
			}
			e.nothingStored(t)
			grant() // the gate in front of the handler reads no body
			if rec := e.sendFile(t, c.user, fpath+"/attachments", "cap.pcap", fileWith(pcapHead, 5000)); rec.Code != 200 {
				t.Errorf("the next upload: %d %.300s", rec.Code, rec.Body.String())
			}
		})
	}
}

// A large file takes minutes. What the gates asked at the start is asked
// again once the file is there, before it is stored: the session, the
// account, the team, and the right to edit by the role as it is then.
func TestUploadAsksAgainAfterTheFile(t *testing.T) {
	exec := func(q string) func(*env) error {
		return func(e *env) error { _, err := e.srv.Store.DB().Exec(q); return err }
	}
	leave := func(e *env) error { return e.srv.Store.RemoveMember("acme", "alice", wDora) }
	demote := func(e *env) error { return e.srv.Store.DB().SetRole("dora", "reviewer") }
	for _, c := range []struct {
		name, user, file string
		complete         bool
		change           func(*env) error
		code             int
		words            string
	}{
		{"logged out", "alice", "cap.pcap", false, func(e *env) error { e.srv.Auth.Logout(e.toks["alice"]); return nil }, http.StatusUnauthorized, "Session expired"},
		{"disabled", "alice", "cap.pcap", false, func(e *env) error { return e.srv.Store.DB().SetDisabled("alice", true) }, http.StatusUnauthorized, "Session expired"},
		{"a new password to set", "alice", "cap.pcap", false, exec("UPDATE users SET must_change = 1 WHERE username = 'alice'"), http.StatusForbidden, "Set a new password first"},
		{"off the team", "alice", "cap.pcap", false, leave, http.StatusNotFound, "not found"},
		{"off the team, a file for git", "alice", "note.txt", false, leave, http.StatusNotFound, "not found"},
		{"no director any more", "dora", "cap.pcap", true, demote, http.StatusForbidden, "only a director or a lead can edit it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			if c.complete {
				e.toComplete(t)
			}
			before, data := e.commits(t), fileWith(pcapHead, 50<<10)
			if strings.HasSuffix(c.file, ".txt") {
				data = fileWith("", 50<<10)
			}
			body, ct := uploadForm(t, "", c.file, data)
			changed := errors.New("the body was not read")
			rec := httptest.NewRecorder()
			e.h.ServeHTTP(rec, e.uploadReq(c.user, ct, io.MultiReader(bytes.NewReader(body[:len(body)/2]),
				meanwhile{func() { changed = c.change(e) }}, bytes.NewReader(body[len(body)/2:]))))
			if changed != nil {
				t.Fatal(changed)
			}
			if b := rec.Body.String(); rec.Code != c.code || !strings.Contains(b, c.words) || strings.Contains(b, "attstrip") {
				t.Errorf("%d %.300s", rec.Code, b)
			}
			e.nothingStored(t)
			if n := e.commits(t); n != before {
				t.Errorf("%d commits more", n-before)
			}
			if n := len(e.log.With("request failed")); n != 0 {
				t.Errorf("a refusal is logged as the server's error:\n%s", e.log.Text())
			}
		})
	}
}

// Who may still do it is not held up: a director made meanwhile adds to a
// finding that was completed meanwhile.
func TestUploadTakesTheRoleOfItsEnd(t *testing.T) {
	e := setup(t)
	body, ct := uploadForm(t, "", "cap.pcap", fileWith(pcapHead, 50<<10))
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, e.uploadReq("alice", ct, io.MultiReader(bytes.NewReader(body[:len(body)/2]), meanwhile{func() {
		e.toComplete(t)
		if err := e.srv.Store.DB().SetRole("alice", "director"); err != nil {
			t.Error(err)
		}
	}}, bytes.NewReader(body[len(body)/2:]))))
	if rec.Code != 200 || e.lastCommit(t) != "alice|F-001: attach cap.pcap" {
		t.Fatalf("%d %q %.300s", rec.Code, e.lastCommit(t), rec.Body.String())
	}
	if a := e.attached(t, "cap.pcap"); a != (store.Attachment{Name: a.Name, Size: 50 << 10, ModTime: a.ModTime, Evidence: true, SHA256: a.SHA256}) {
		t.Fatalf("listed as %+v", a)
	}
}
