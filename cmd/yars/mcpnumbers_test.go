package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

const localNote = "the server gave no number: another person may take this one; the push tells"

// madeOverMCP runs yars mcp on the clone, has it make a finding for each
// title and returns the IDs and notes. Every request must get its own line of
// JSON, and nothing else may be on stdout: it speaks the protocol.
func madeOverMCP(t *testing.T, clone string, titles ...string) (ids, notes []string) {
	t.Helper()
	var in strings.Builder
	line := func(id int, tool string, args map[string]string) {
		b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
		if err != nil {
			t.Fatal(err)
		}
		in.Write(append(b, '\n'))
	}
	for i, title := range titles {
		line(2*i, "create_finding", map[string]string{"engagement": "acme", "title": title})
		line(2*i+1, "list_engagements", map[string]string{}) // read after the asking
	}
	var out bytes.Buffer
	if err := runMCP([]string{"--data", clone, "--user", "alice"}, strings.NewReader(in.String()), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2*len(titles) {
		t.Fatalf("%d answers for %d requests:\n%s", len(lines), 2*len(titles), out.String())
	}
	for i, l := range lines {
		var a struct {
			ID     int
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if err := json.Unmarshal([]byte(l), &a); err != nil || a.ID != i || a.Result.IsError || len(a.Result.Content) == 0 {
			t.Fatalf("answer %d: %v\n%s", i, err, l)
		}
		if i%2 == 1 {
			continue
		}
		var made struct{ ID, Note string }
		if err := json.Unmarshal([]byte(a.Result.Content[0].Text), &made); err != nil {
			t.Fatalf("answer %d: %v\n%s", i, err, l)
		}
		ids, notes = append(ids, made.ID), append(notes, made.Note)
	}
	return ids, notes
}

// create_finding on a clone takes a number the server reserves, so a finding
// made on the website meanwhile has another one, and the push is accepted.
func TestLocalCreateReserves(t *testing.T) {
	p := newEnv(t)
	if _, err := p.st.CreateFinding("acme", "Open redirect", config.User{Username: "dora"}.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	ids, notes := madeOverMCP(t, p.clone, "XSS", "SSRF")
	if strings.Join(ids, " ") != "F-003 F-004" || strings.Join(notes, "") != "" {
		t.Fatalf("made %v, notes %q", ids, notes)
	}
	if got := p.reserved(); len(got) != 2 || got[3] != "alice" || got[4] != "alice" {
		t.Errorf("reserved %v", got)
	}
	p.pull()
	gitAs(t, p.acme(), "alice", "push", "-q", "origin", "HEAD")
	if got := p.reserved(); len(got) != 0 {
		t.Errorf("reserved after the push: %v", got)
	}
}

// Without an answer the clone's next number is taken, with a note, and the
// second finding does not wait for the server again.
func TestLocalCreateOffline(t *testing.T) {
	p := newEnv(t)
	var asked atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		<-r.Context().Done()
	}))
	defer slow.Close()
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", withLogin(t, slow.URL, "alice", "pw")+"/git/e/acme")
	oldLimit, oldPause := numberTimeout, numberPause
	defer func() { numberTimeout, numberPause = oldLimit, oldPause }()
	numberTimeout = 300 * time.Millisecond
	ids, notes := madeOverMCP(t, p.clone, "XSS", "SSRF", "CSRF")
	if strings.Join(ids, " ") != "F-002 F-003 F-004" || notes[0] != localNote || notes[1] != localNote || notes[2] != localNote {
		t.Errorf("made %v, notes %q", ids, notes)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("asked %d times", n)
	}
	// it asks again once the pause is over
	asked.Store(0)
	numberPause = 0
	if madeOverMCP(t, p.clone, "IDOR", "XXE"); asked.Load() != 2 {
		t.Errorf("without a pause: asked %d times", asked.Load())
	}
}

// A refusal is an answer: the next finding asks again.
func TestLocalCreateRefused(t *testing.T) {
	p := newEnv(t)
	if _, err := p.st.ReserveIDs("acme", 20, config.User{Username: "alice", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	from := numberFrom(p.clone)
	if n, err := from("acme"); err == nil || !strings.Contains(err.Error(), "20 numbers are reserved for you already") {
		t.Fatalf("number %d, %v", n, err)
	}
	if err := p.st.DB().DropReservations("acme", []int{2}); err != nil {
		t.Fatal(err)
	}
	if n, err := from("acme"); err != nil || n != 2 {
		t.Fatalf("number %d, %v", n, err)
	}
}

// The pause is the engagement's own, and only after its server was asked: one
// that cannot be asked costs the others no number.
func TestLocalCreatePause(t *testing.T) {
	p := newEnv(t)
	noUserGit(t)
	origin := withLogin(t, p.url, "alice", "pw") + "/git/e/acme"
	odd := filepath.Join(p.clone, "engagements", "odd")
	gitAs(t, p.clone, "alice", "init", "-q", odd)
	from := numberFrom(p.clone)
	if n, err := from("odd"); !errors.Is(err, errNoOrigin) {
		t.Fatalf("no origin: number %d, %v", n, err)
	}
	if n, err := from("acme"); err != nil || n != 2 {
		t.Errorf("after one without an origin: number %d, %v", n, err)
	}
	// a login saved now is used now
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", p.url+"/git/e/acme")
	if n, err := from("acme"); !errors.Is(err, errNoLogin) {
		t.Fatalf("no login: number %d, %v", n, err)
	}
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", origin)
	if n, err := from("acme"); err != nil || n != 3 {
		t.Errorf("with a login again: number %d, %v", n, err)
	}
	// an answer that cannot be read is not asked for again and again: each
	// may spend a number
	var asked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1) }))
	defer other.Close()
	gitAs(t, odd, "alice", "remote", "add", "origin", withLogin(t, other.URL, "alice", "pw")+"/git/e/odd")
	for range 2 {
		if n, err := from("odd"); !errors.Is(err, errBadAnswer) {
			t.Errorf("no answer: number %d, %v", n, err)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("asked %d times", n)
	}
	if n, err := from("acme"); err != nil || n != 4 {
		t.Errorf("while another one is paused: number %d, %v", n, err)
	}
}

// A clone without a saved login takes a number of its own. Nobody is asked
// for a login, which would read the protocol's stdin.
func TestLocalCreateNoLogin(t *testing.T) {
	p := newEnv(t)
	noUserGit(t)
	gitAs(t, p.acme(), "alice", "remote", "set-url", "origin", p.url+"/git/e/acme")
	ids, notes := madeOverMCP(t, p.clone, "XSS", "SSRF")
	if strings.Join(ids, " ") != "F-002 F-003" || notes[0] != localNote || notes[1] != localNote {
		t.Errorf("made %v, notes %q", ids, notes)
	}
}
