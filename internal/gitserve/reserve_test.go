package gitserve

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
)

type reserveAnswer struct {
	IDs      []string
	Author   string
	Sections []string
	Error    string
}

// setupReserve is setupLint with the reserve endpoint as yars serve sets it.
func setupReserve(t *testing.T) *lintEnv {
	t.Helper()
	e := setupLint(t)
	e.gs.Reserve = e.st.ReserveIDs
	e.gs.Sections = func() []string { return e.st.Config().Sections }
	return e
}

// reserve asks for finding numbers of eng with a query ("count=5") as user/pw.
func (e *lintEnv) reserve(t *testing.T, method, eng, query, user, pw, body string) (*http.Response, string, reserveAnswer) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+"/git/e/"+eng+"/reserve?"+query, strings.NewReader(body))
	if user != "" {
		req.SetBasicAuth(user, pw)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var a reserveAnswer
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(b, &a); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
	}
	return resp, string(b), a
}

// rows is how many numbers are reserved in all engagements.
func (e *lintEnv) rows(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.d.QueryRow("SELECT count(*) FROM id_reservations").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The answer has what a new finding's file needs: the numbers after acme's
// F-001, the account's name and the team's sections.
func TestReserve(t *testing.T) {
	e := setupReserve(t)
	resp, body, a := e.reserve(t, "POST", "acme", "", "alice", "pw", "")
	if resp.StatusCode != 200 || !slices.Equal(a.IDs, []string{"F-002"}) || a.Author != "alice" || !slices.Equal(a.Sections, config.Default().Sections) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if resp, body, a = e.reserve(t, "POST", "acme", "count=5", "alice", "pw", ""); resp.StatusCode != 200 || !slices.Equal(a.IDs, []string{"F-003", "F-004", "F-005", "F-006", "F-007"}) {
		t.Fatalf("five: %d %s", resp.StatusCode, body)
	}
	got, err := e.d.Reserved("acme")
	if err != nil || len(got) != 6 || got[7] != "alice" {
		t.Fatalf("reserved %v %v", got, err)
	}
	// an empty list, not null, when the server knows no sections
	e.gs.Sections = nil
	if _, body, _ = e.reserve(t, "POST", "acme", "", "alice", "pw", ""); !strings.Contains(body, `"sections":[]`) {
		t.Fatalf("no sections: %s", body)
	}
}

func TestReserveStatus(t *testing.T) {
	e := setupReserve(t)
	for _, c := range []struct {
		name, query, body string
		code              int
		want              string
	}{
		{"none", "count=0", "", 422, "the count must be 1 to 20"},
		{"too many", "count=21", "", 422, "the count must be 1 to 20"},
		{"no number", "count=x", "", 422, "the count must be 1 to 20"},
		{"empty", "count=", "", 422, "the count must be 1 to 20"},
		{"a large body", "", strings.Repeat("x", 1025), 413, ""},
	} {
		resp, body, a := e.reserve(t, "POST", "acme", c.query, "alice", "pw", c.body)
		if resp.StatusCode != c.code || a.Error != c.want {
			t.Errorf("%s: %d %s", c.name, resp.StatusCode, body)
		}
	}
	if resp, _, _ := e.reserve(t, "POST", "acme", "", "", "", ""); resp.StatusCode != 401 {
		t.Errorf("no login: %d", resp.StatusCode)
	}
	if n := e.rows(t); n != 0 {
		t.Fatalf("the refusals reserved %d", n)
	}
	// a small body is not read
	if resp, body, _ := e.reserve(t, "POST", "acme", "count=20", "alice", "pw", "{}"); resp.StatusCode != 200 {
		t.Fatalf("a small body: %d %s", resp.StatusCode, body)
	}
	if resp, body, a := e.reserve(t, "POST", "acme", "", "alice", "pw", ""); resp.StatusCode != 422 || !strings.HasPrefix(a.Error, "20 numbers are reserved for you already: F-002, ") {
		t.Errorf("the 21st: %d %s", resp.StatusCode, body)
	}
	if err := e.st.Archive("acme", config.User{Username: "dora", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	if resp, body, a := e.reserve(t, "POST", "acme", "", "alice", "pw", ""); resp.StatusCode != 409 || a.Error != "the engagement is archived (read only)" {
		t.Errorf("archived: %d %s", resp.StatusCode, body)
	}
	// the cause is the log's, not the client's
	lg, out := logs.NewRecorder()
	e.gs.Logger = lg
	e.gs.Reserve = func(string, int, config.User) ([]string, error) { return nil, errors.New("disk full") }
	if resp, body, _ := e.reserve(t, "POST", "other", "", "alice", "pw", ""); resp.StatusCode != 500 || strings.Contains(body, "disk") {
		t.Errorf("a failure: %d %s", resp.StatusCode, body)
	}
	if recs := out.With("git: the finding numbers are not reserved"); len(recs) != 1 || recs[0].Str("err") != "disk full" || recs[0].Str("eng") != "other" || recs[0].Str("user") != "alice" {
		t.Errorf("log:\n%s", out.Text())
	}
	e.gs.Reserve = nil
	if resp, _, _ := e.reserve(t, "POST", "acme", "", "alice", "pw", ""); resp.StatusCode != 404 {
		t.Errorf("without the endpoint: %d", resp.StatusCode)
	}
}

// A token reserves numbers when it may create findings, in its engagements.
func TestReserveToken(t *testing.T) {
	e := setupReserve(t)
	tk := auth.NewTokens(e.d)
	token := func(scopes ...string) string {
		t.Helper()
		tok, _, err := tk.Create("alice", "alice", db.TokenSpec{Kind: db.TokenGit, Scopes: scopes, Engagements: []string{"acme"}})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	const no = "this token cannot create findings\n"
	for _, c := range []struct {
		name, pw string
		code     int
		body     string // "" is not looked at
	}{
		{"read-only", e.tokR, 403, no},
		{"edit only", token("edit"), 403, no},
		{"another engagement's", e.tokO, 403, ""},
		{"create", token("create"), 200, ""},
		{"every action", token(db.ScopeAll), 200, ""},
	} {
		was := e.rows(t)
		resp, body, _ := e.reserve(t, "POST", "acme", "", "alice", c.pw, "")
		if resp.StatusCode != c.code || c.body != "" && body != c.body {
			t.Errorf("%s: %d %s", c.name, resp.StatusCode, body)
		}
		if got := e.rows(t) - was; got != 0 && c.code != 200 {
			t.Errorf("%s: %d reserved", c.name, got)
		}
	}
}

// Somebody not on the team gets the answer for an engagement that does not
// exist, also when the store is the one to say so.
func TestReserveNotOnTeam(t *testing.T) {
	e := setupReserve(t)
	ask := func(eng string) string {
		t.Helper()
		resp, body, _ := e.reserve(t, "POST", eng, "", "pen2", "pw", "")
		return fmt.Sprint(resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	none := ask("nosuch")
	if !strings.HasPrefix(none, "404") || !strings.Contains(none, "no such engagement, or you are not on its team") {
		t.Fatalf("unknown: %s", none)
	}
	if got := ask("acme"); got != none {
		t.Errorf("not on the team: %s", got)
	}
	e.gs.CanSee = nil
	if got := ask("acme"); got != none {
		t.Errorf("by the store: %s", got)
	}
	if n := e.rows(t); n != 0 {
		t.Fatalf("%d reserved", n)
	}
}

func TestReserveGET(t *testing.T) {
	e := setupReserve(t)
	resp, _, _ := e.reserve(t, "GET", "acme", "", "alice", "pw", "")
	if resp.StatusCode != 405 || resp.Header.Get("Allow") != "POST" || e.rows(t) != 0 {
		t.Fatalf("%d %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
}

// A client that announces a body and never sends it gets its answer, a
// refusal too.
func TestReserveStalledBody(t *testing.T) {
	e := setupReserve(t)
	old := lintReadTimeout
	lintReadTimeout = 300 * time.Millisecond
	defer func() { lintReadTimeout = old }()
	for method, want := range map[string]string{"POST": "HTTP/1.1 200", "PUT": "HTTP/1.1 405"} {
		conn, err := net.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "%s /git/e/acme/reserve HTTP/1.1\r\nHost: x\r\nAuthorization: Basic %s\r\nContent-Length: 100\r\n\r\n", method, base64.StdEncoding.EncodeToString([]byte("alice:pw")))
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 12)
		if _, err := io.ReadFull(conn, b); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", method, b, err)
		}
	}
}

func TestReserveRouteWord(t *testing.T) {
	if got := routeWord("/git/e/acme/reserve"); got != "git reserve" {
		t.Fatalf("%q", got)
	}
}
