package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/mcp"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

// runMCP serves MCP over stdio on a local clone as the given user: content
// only (workflow and chat are on the server). A new finding's number is asked
// of the server when it can be (numberFrom). The server-side push policy
// re-checks everything when the commits are pushed.
func runMCP(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	data := fs.String("data", ".", "local clone of the data repo")
	user := fs.String("user", "", "your YARS username (commits are authored as this user)")
	role := fs.String("role", "pentester", "your role (pentester, reviewer, director); the simple workflow has none")
	email := fs.String("email", "", "git email (default <user>@yars.local, must match your YARS account)")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !store.ValidID(*user) || !config.ValidRole(*role) {
		return fmt.Errorf("usage: yars mcp --data <clone> --user <name> [--role pentester]")
	}
	r, err := gitrepo.Open(*data)
	if err != nil {
		return err
	}
	if oneEngagement(r.Dir) {
		// every path of the store starts at engagements/<id>: such a folder
		// would list no engagement, find no finding and take the default
		// configuration, so it is refused before anything is served
		return fmt.Errorf("%s is the repository of one engagement: yars mcp needs the clone of the main repository (git clone <server>/git/yars, see docs/mcp.md) or the server's /mcp", *data)
	}
	cfg, err := config.Load(r.Dir)
	if err != nil {
		return err
	}
	u, err := mcpUser(cfg, flagGiven(fs, "role"), config.User{Username: *user, Role: *role, Email: *email})
	if err != nil {
		return err
	}
	// stdout speaks the protocol: what the parts log goes to stderr
	lg := termLogger()
	st := store.New(r, cfg, nil)
	st.Logger = lg
	st.NumberFrom = numberFrom(r.Dir)
	eng := rules.NewEngine(rules.DirFor(r.Dir), cfg)
	eng.SetLogger(lg)
	st.Linter = eng
	srv := mcpServer(st, index.New(st, r), eng, cfg, nil)
	srv.Logger = lg
	return srv.ServeStdio(context.Background(), u, in, out)
}

// oneEngagement reports whether dir is the repository of one engagement (a
// clone of /git/e/<id>, or engagements/<id> of a main clone): its root holds
// engagement.yaml and no engagements folder.
func oneEngagement(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "engagement.yaml")); err != nil {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "engagements"))
	return errors.Is(err, os.ErrNotExist)
}

// mcpUser is the account yars mcp serves as: u as the flags give it, but a
// director in the simple workflow, as every account of it is stored
// (roleGiven: --role was set, and then only director may be).
func mcpUser(cfg config.Config, roleGiven bool, u config.User) (config.User, error) {
	if cfg.Simple() {
		role, err := simpleRole(roleGiven, u.Role)
		if err != nil {
			return config.User{}, err
		}
		u.Role = role
	}
	return u, nil
}

// mcpServer is the MCP server of yars serve and yars mcp, naming the
// build's version (users nil: a clone, where the push policy validates
// reviewers).
func mcpServer(st *store.Store, ix *index.Index, eng *rules.Engine, cfg config.Config, users func() []config.User) *mcp.Server {
	return &mcp.Server{Store: st, Index: ix, Rules: eng, Cfg: cfg, Users: users, Version: buildVersion()}
}
