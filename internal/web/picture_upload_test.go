package web

import (
	"bytes"
	"errors"
	"image/color"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// pictureUploads are the addresses that take a picture whole before they do
// anything with it, beside Add file's.
var pictureUploads = []struct{ name, path string }{
	{"redact", fpath + "/attachments/shot.png/redact"},
	{"report", reportFiles},
	{"report redact", reportFiles + "/shot.png/redact"},
}

// eachPictureUpload runs fn for each of them, on a server whose finding and
// report have the picture shot.png. same tells whether nothing was changed.
func eachPictureUpload(t *testing.T, fn func(t *testing.T, e *env, path string, same func() bool)) {
	for _, c := range pictureUploads {
		t.Run(c.name, func(t *testing.T) {
			e := setupSerial(t)
			e.reportShot(t, "alice", color.White)
			if rec := e.sendFile(t, "alice", fpath+"/attachments", "shot.png", testPNG(t, color.White)); rec.Code != 200 {
				t.Fatalf("upload %d", rec.Code)
			}
			before := e.commits(t)
			fn(t, e, c.path, func() bool { return e.commits(t) == before })
		})
	}
}

// A slow line is never cut: the request outlasts both of the server's
// timeouts, and is answered.
func TestPictureUploadOutlivesReadTimeout(t *testing.T) {
	eachPictureUpload(t, func(t *testing.T, e *env, path string, same func() bool) {
		srv := httptest.NewUnstartedServer(e.h)
		srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
		srv.Start()
		t.Cleanup(srv.Close)
		body, ct := uploadForm(t, "", "shot.png", testPNG(t, color.Black))
		conn := e.dialTo(t, srv, path, ct, len(body), nil)
		for piece := range slices.Chunk(body, len(body)/4+1) {
			if _, err := conn.Write(piece); err != nil {
				t.Fatalf("cut off: %v", err)
			}
			time.Sleep(150 * time.Millisecond) // 600 ms in all; longer does no harm
		}
		if resp, b := answer(t, conn); resp.StatusCode != 200 || !strings.Contains(b, "attstrip") {
			t.Fatalf("%d %.300s", resp.StatusCode, b)
		}
		if same() {
			t.Fatal("not stored")
		}
	})
}

// A client that stops sending is cut after the idle time, and changes nothing.
func TestPictureUploadStalledIsCut(t *testing.T) {
	eachPictureUpload(t, func(t *testing.T, e *env, path string, same func() bool) {
		e.srv.uploadIdle = time.Second
		srv := httptest.NewServer(e.h)
		t.Cleanup(srv.Close)
		body, ct := uploadForm(t, "", "shot.png", testPNG(t, color.Black))
		conn := e.dialTo(t, srv, path, ct, len(body), body[:len(body)/2])
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		if resp, b := answer(t, conn); resp.StatusCode != http.StatusBadRequest || strings.Contains(b, "attstrip") { // and nothing more is sent
			t.Fatalf("%d %.300s", resp.StatusCode, b)
		}
		if !same() {
			t.Fatal("half a picture changed something")
		}
	})
}

// What the gates asked at the start is asked again once the picture is there.
func TestPictureUploadAsksAgainAfterTheFile(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*env) error
		code   int
		words  string
	}{
		{"disabled", func(e *env) error { return e.srv.Store.DB().SetDisabled("alice", true) }, http.StatusUnauthorized, "Session expired"},
		{"off the team", func(e *env) error { return e.srv.Store.RemoveMember("acme", "alice", wDora) }, http.StatusNotFound, "not found"},
	} {
		t.Run(c.name, func(t *testing.T) {
			eachPictureUpload(t, func(t *testing.T, e *env, path string, same func() bool) {
				body, ct := uploadForm(t, "", "shot.png", testPNG(t, color.Black))
				changed := errors.New("the body was not read")
				rec := httptest.NewRecorder()
				e.h.ServeHTTP(rec, e.uploadTo("alice", path, ct, io.MultiReader(bytes.NewReader(body[:len(body)/2]),
					meanwhile{func() { changed = c.change(e) }}, bytes.NewReader(body[len(body)/2:]))))
				if changed != nil {
					t.Fatal(changed)
				}
				if b := rec.Body.String(); rec.Code != c.code || !strings.Contains(b, c.words) || strings.Contains(b, "attstrip") {
					t.Errorf("%d %.300s", rec.Code, b)
				}
				if !same() {
					t.Error("the picture is stored")
				}
			})
		})
	}
}

// A redaction goes by the role as it is once the picture is there.
func TestRedactTakesTheRoleOfItsEnd(t *testing.T) {
	e := setup(t)
	redacted(t, e)
	e.toComplete(t)
	before := e.commits(t)
	body, ct := uploadForm(t, "", "shot.png", testPNG(t, color.Gray{Y: 32}))
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, e.uploadTo("dora", fpath+"/attachments/shot.png/redact", ct, io.MultiReader(bytes.NewReader(body[:len(body)/2]), meanwhile{func() {
		if err := e.srv.Store.DB().SetRole("dora", "reviewer"); err != nil {
			t.Error(err)
		}
	}}, bytes.NewReader(body[len(body)/2:]))))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "only a director or a lead can edit it") || e.commits(t) != before {
		t.Fatalf("%d %.300s, %d commits more", rec.Code, rec.Body.String(), e.commits(t)-before)
	}
}
