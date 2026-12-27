package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
)

// addAccounts stores the accounts a new engagement's team can name.
func addAccounts(t *testing.T, s *Store, us ...config.User) {
	t.Helper()
	for _, u := range us {
		if err := s.DB().AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
}

// noFolder fails when engagement id has a folder.
func noFolder(t *testing.T, dir, id string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, "engagements", id)); !os.IsNotExist(err) {
		t.Fatalf("engagements/%s is there: %v", id, err)
	}
}

// A new engagement is a pentest with its creator and the named accounts on
// its team, each once, with the two audit rows of the website.
func TestNewEngagementTeamAndAudit(t *testing.T) {
	s, dir := newStore(t)
	addAccounts(t, s, uAlice, uBob, uDora)
	team, err := s.NewEngagement(Engagement{ID: " beta ", Name: " Beta ", Client: " ACME ", Type: "retest", Source: "old"}, []string{"alice", " bob ", "dora", "alice", ""}, uDora)
	if err != nil || !slices.Equal(team, []string{"dora", "alice", "bob"}) {
		t.Fatalf("team %q %v", team, err)
	}
	on, err := s.Members("beta")
	slices.Sort(on)
	if err != nil || !slices.Equal(on, []string{"alice", "bob", "dora"}) {
		t.Fatalf("members %q %v", on, err)
	}
	e, err := s.Engagement("beta")
	if err != nil || e.Type != "pentest" || e.Source != "" || e.Name != "Beta" || e.Client != "ACME" {
		t.Fatalf("engagement %+v %v", e, err)
	}
	if got := logOf(t, filepath.Join(dir, "engagements", "beta"), "%an|%s"); got != "dora|engagement beta: create" {
		t.Fatalf("commit %q", got)
	}
	l, err := s.DB().AuditLog(5)
	if err != nil || len(l) != 2 {
		t.Fatalf("audit %+v %v", l, err)
	}
	for i, action := range []string{"eng.create", "eng.member.add"} {
		if a := l[i]; a.Action != action || a.Actor != "dora" || a.Target != "beta" || a.Detail != "dora, alice, bob" {
			t.Fatalf("audit row %d: %+v", i, a)
		}
	}
}

// Directors and admins create engagements; in the simple workflow everyone.
func TestNewEngagementWho(t *testing.T) {
	s, dir := newStore(t)
	for _, u := range []config.User{uAlice, uBob} {
		if _, err := s.NewEngagement(Engagement{ID: "gamma", Name: "Gamma"}, nil, u); !denied(err) || !strings.Contains(err.Error(), "only a director or an admin can create an engagement") {
			t.Fatalf("%s: %v", u.Username, err)
		}
		noFolder(t, dir, "gamma")
	}
	ann := config.User{Username: "ann", Role: "pentester", IsAdmin: true}
	if team, err := s.NewEngagement(Engagement{ID: "gamma", Name: "Gamma"}, nil, ann); err != nil || !slices.Equal(team, []string{"ann"}) {
		t.Fatalf("an admin: %q %v", team, err)
	}
	simple, _ := newSimpleStore(t)
	if team, err := simple.NewEngagement(Engagement{ID: "gamma", Name: "Gamma"}, nil, sBen); err != nil || !slices.Equal(team, []string{"ben"}) {
		t.Fatalf("simple: %q %v", team, err)
	}
}

// A value that is not taken is refused before anything is written.
func TestNewEngagementRefusesValues(t *testing.T) {
	s, dir := withEngagement(t)
	off := config.User{Username: "gone", Role: "pentester", Disabled: true}
	addAccounts(t, s, uAlice, off)
	for _, c := range []struct {
		e    Engagement
		team []string
		want string
	}{
		{Engagement{ID: "a b", Name: "X"}, nil, `invalid engagement id "a b"`},
		{Engagement{ID: "delta", Name: "  "}, nil, "name is required"},
		{Engagement{ID: "delta", Name: "X", Client: "a\nb"}, nil, "client must be one line"},
		{Engagement{ID: "delta", Name: "X", Start: "7 Nov"}, nil, "dates are YYYY-MM-DD"},
		{Engagement{ID: "delta", Name: "X", Start: "2026-11-07", End: "2026-11-04"}, nil, "the end is before the start"},
		{Engagement{ID: eng, Name: "X"}, nil, "ID already used"},
		{Engagement{ID: "delta", Name: "X"}, []string{"alice", "zed"}, "unknown account zed"},
		{Engagement{ID: "delta", Name: "X"}, []string{"gone"}, "unknown account gone"},
	} {
		_, err := s.NewEngagement(c.e, c.team, uDora)
		if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v %q: %v, want %q", c.e, c.team, err, c.want)
		}
		if errors.Is(err, ErrEngagementTaken) != (c.e.ID == eng) {
			t.Errorf("%+v: taken: %v", c.e, err)
		}
		noFolder(t, dir, "delta")
	}
	if l, _ := s.DB().AuditLog(5); len(l) != 0 {
		t.Fatalf("audited: %+v", l)
	}
}

// The ID of a new engagement or retest has at most MaxNewID characters, whoever
// makes it. An engagement that has a longer one from before opens, is changed
// and is retested.
func TestNewEngagementIDLength(t *testing.T) {
	s, dir := withEngagement(t)
	f, err := s.CreateFinding(eng, "SQLi", alice)
	if err != nil {
		t.Fatal(err)
	}
	fits, over, far := strings.Repeat("a", 64), strings.Repeat("a", 65), strings.Repeat("a", 300)
	retest := func(e Engagement, source string) (err error) {
		whileComplete(t, s, source, "F-001", func() { err = s.CreateRetest(e, source, []string{f.Dir}, "", uDora) })
		return err
	}
	makes := map[string]func(Engagement) error{
		"New engagement": func(e Engagement) error { _, err := s.NewEngagement(e, nil, uDora); return err },
		"the store":      func(e Engagement) error { return s.CreateEngagement(e, alice) },
		"New retest":     func(e Engagement) error { return retest(e, eng) },
	}
	for who, create := range makes {
		for _, id := range []string{over, far} {
			if err := create(Engagement{ID: id, Name: "X"}); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "ID: at most 64 characters") {
				t.Errorf("%s, %d characters: %v", who, len(id), err)
			}
		}
		noFolder(t, dir, over)
		id := fits[:60] + strings.ReplaceAll(who, " ", "")[:4]
		if err := create(Engagement{ID: id, Name: "X"}); err != nil {
			t.Errorf("%s, 64 characters: %v", who, err)
		}
	}

	old := strings.Repeat("old-", 25)
	if err := s.CreateEngagement(Engagement{ID: "old", Name: "Old"}, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateFinding("old", "SQLi", alice); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "engagements", "old"), filepath.Join(dir, "engagements", old)); err != nil {
		t.Fatal(err)
	}
	e, err := s.Engagement(old)
	if err != nil || e.Name != "Old" {
		t.Fatalf("%+v %v", e, err)
	}
	if err := s.UpdateSection(old, f.Dir, "Impact", "DB read", "", alice); err != nil {
		t.Errorf("an edit: %v", err)
	}
	if err := retest(Engagement{ID: "old-retest", Name: "Again"}, old); err != nil {
		t.Errorf("a retest: %v", err)
	}
	if e, err := s.Engagement("old-retest"); err != nil || e.Source != old {
		t.Errorf("the retest is of %q, %v", e.Source, err)
	}
}

// A folder that is no engagement is not a taken ID: the caller gets an error
// of the server, and the folder stays as it was.
func TestNewEngagementFolderInTheWay(t *testing.T) {
	s, dir := withEngagement(t)
	stray := filepath.Join(dir, "engagements", "stray")
	if err := os.MkdirAll(stray, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stray, "engagement.yaml.incomplete"), []byte("name: X\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := s.NewEngagement(Engagement{ID: "stray", Name: "Stray"}, nil, uDora)
	if err == nil || errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(stray, "engagement.yaml.incomplete")); err != nil || string(b) != "name: X\n" {
		t.Fatalf("the folder changed: %q %v", b, err)
	}
	if on, _ := s.Members("stray"); len(on) != 0 {
		t.Fatalf("team %q", on)
	}
}

// A failed commit is not a taken ID either.
func TestNewEngagementCommitFails(t *testing.T) {
	s, dir := withEngagement(t)
	lock := filepath.Join(dir, ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := s.NewEngagement(Engagement{ID: "beta", Name: "Beta"}, nil, uDora)
	if err == nil || errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "index.lock") {
		t.Fatalf("err %v", err)
	}
	if on, _ := s.Members("beta"); len(on) != 0 {
		t.Fatalf("team %q", on)
	}
}

// Two at once for one ID: one is made, the other hears that the ID is taken,
// and the team is the winner's.
func TestNewEngagementTakenMeanwhile(t *testing.T) {
	s, _ := withEngagement(t)
	addAccounts(t, s, uAlice, uBob)
	dirs := []config.User{uDora, {Username: "dan", Role: "director"}}
	mates := []string{"alice", "bob"}
	var errs [2]error
	var wg sync.WaitGroup
	for i := range dirs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = s.NewEngagement(Engagement{ID: "beta", Name: "Beta"}, []string{mates[i]}, dirs[i])
		}()
	}
	wg.Wait()
	won := 0
	if errs[0] != nil {
		won = 1
	}
	if errs[won] != nil || !errors.Is(errs[1-won], ErrEngagementTaken) {
		t.Fatalf("errors %v", errs)
	}
	want := []string{dirs[won].Username, mates[won]}
	slices.Sort(want)
	on, err := s.Members("beta")
	slices.Sort(on)
	if err != nil || !slices.Equal(on, want) {
		t.Fatalf("members %q %v, want %q", on, err, want)
	}
}

// CreateEngagement says who took the ID, under its lock: a caller that
// looked before cannot tell it from another failure.
func TestCreateEngagementTaken(t *testing.T) {
	s, _ := withEngagement(t)
	if err := s.CreateEngagement(Engagement{ID: eng, Name: "again"}, alice); !errors.Is(err, ErrEngagementTaken) {
		t.Fatalf("err %v", err)
	}
}

// The team lives in the database: without one nothing is created.
func TestNewEngagementNoDatabase(t *testing.T) {
	dir := t.TempDir()
	r, err := gitrepo.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(r, config.Default(), nil).NewEngagement(Engagement{ID: "beta", Name: "Beta"}, nil, uDora); !errors.Is(err, ErrNoDB) {
		t.Fatalf("err %v", err)
	}
	noFolder(t, dir, "beta")
}
