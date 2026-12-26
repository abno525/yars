package gitserve

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// notThere is the answer for an engagement that does not exist, and for one
// the account is not on.
const notThere = "no such engagement, or you are not on its team"

// gitEnv is a git server over a store with a database.
type gitEnv struct {
	srv  *httptest.Server
	st   *store.Store
	d    *db.DB
	gs   *Server
	tokR string // alice's read-only git token
}

// setupEnv is a git server with the engagement acme, and alice on its team.
func setupEnv(t *testing.T) *gitEnv {
	t.Helper()
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(filepath.Join(t.TempDir(), "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(r, config.Default(), d)
	if err := st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, gitrepo.Author{Name: "a", Email: "a@a"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddUser(config.User{Username: "alice", Role: "pentester", PasswordHash: testHash(t, "pw")}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddMembers("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	tk := auth.NewTokens(d)
	tokR, _, err := tk.Create("alice", "alice", db.TokenSpec{Kind: db.TokenGit, Scopes: []string{db.ScopeRead}, Engagements: []string{"acme"}})
	if err != nil {
		t.Fatal(err)
	}
	gs := &Server{Repo: r, Auth: auth.New(d), Tokens: tk, CanSee: st.CanSee, Sync: st.SyncPointers, Invalidate: st.Invalidate}
	if err := gs.Setup(); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/git/", gs.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &gitEnv{srv: srv, st: st, d: d, gs: gs, tokR: tokR}
}
