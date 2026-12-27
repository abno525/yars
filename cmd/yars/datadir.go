package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
)

// dataEnv names the data folder when --data is not given.
const dataEnv = "YARS_DATA"

// dataFlag adds --data to a command that works on the server's data
// folder; resolveData then fills in the default.
func dataFlag(f *flag.FlagSet) *string {
	return f.String("data", "", "data folder (default: "+dataEnv+", then yars use, then .)")
}

// userConfigPath is yars' own settings file: $XDG_CONFIG_HOME/yars/
// config.yaml, or ~/.config/yars/config.yaml (a relative XDG_CONFIG_HOME
// is ignored, as the XDG spec says).
func userConfigPath() (string, error) {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "yars", "config.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "yars", "config.yaml"), nil
}

type userConfig struct {
	Data string `yaml:"data"`
}

// resolveData is the data folder a command works on, and where it came
// from: the --data flag when given (even "."), else YARS_DATA, else data:
// in the user's config file (yars use), else ".".
func resolveData(f *flag.FlagSet, v string) (string, string, error) {
	set := false
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "data" {
			set = true
		}
	})
	if set {
		return v, "--data", nil
	}
	if e := os.Getenv(dataEnv); e != "" {
		return e, dataEnv, nil
	}
	p, err := userConfigPath()
	if err != nil {
		return ".", "default", nil
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return ".", "default", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", p, err)
	}
	var c userConfig
	if err := yaml.Unmarshal(b, &c); err != nil {
		return "", "", fmt.Errorf("%s: %w", p, err)
	}
	switch {
	case c.Data == "":
		return ".", "default", nil
	case !filepath.IsAbs(c.Data):
		return "", "", fmt.Errorf("%s: data must be an absolute path (set it with yars use <dir>)", p)
	}
	return c.Data, p, nil
}

// openData resolves the data folder and opens its main repository.
func openData(f *flag.FlagSet, v string) (*gitrepo.Repo, error) {
	dir, _, err := resolveData(f, v)
	if err != nil {
		return nil, err
	}
	return gitrepo.Open(dir)
}

// refuseClone refuses a clone of a data folder: a repository with a git
// remote and no .yars/yars.db. yars init makes the database and git ignores
// it, so a clone has none. The start's reset would
// discard what its owner has not committed. A server's folder with a remote
// has the database; one that lost it and has no remote still gets a new one
// at the start.
func refuseClone(dir string) error {
	if exists(db.Path(dir)) {
		return nil
	}
	// the repository's own settings: a remote of the account's global config
	// makes no clone
	if _, err := gitIn(dir, "config", "--local", "--get-regexp", `^remote\..*\.url$`); err != nil {
		return nil // git finds no remote
	}
	return fmt.Errorf("%s is a clone, not the server's data folder (it has a git remote and no .yars/yars.db)", dir)
}

// The words of yars check for a folder that lost its database, and for one
// from before there was any.
const (
	noDatabase = ".yars/yars.db is missing: the next start makes an empty one, without accounts"
	runMigrate = "run yars migrate: "
)

// openServerData is openData for a command that works on the server's
// database: it refuses a clone, and a folder without the database. An empty
// one made here would look like the server's, with its accounts gone.
func openServerData(f *flag.FlagSet, v string) (*gitrepo.Repo, error) {
	r, err := openData(f, v)
	if err != nil {
		return nil, err
	}
	if err := refuseClone(r.Dir); err != nil {
		return nil, err
	}
	if !exists(db.Path(r.Dir)) {
		if items := legacyItems(r.Dir); len(items) > 0 {
			return nil, fmt.Errorf("%s: %s%s", r.Dir, runMigrate, strings.Join(items, ", "))
		}
		return nil, fmt.Errorf("%s: %s", r.Dir, noDatabase)
	}
	return r, nil
}

// checkDataFolder refuses a git repository that is no YARS data folder: one
// with .yars/config.yaml neither in its files nor in its last commit. Every
// yars init has written and committed that file (yars seed and the Docker
// image run it, a restore unpacks it), and nothing in YARS deletes it. A data
// folder whose file was deleted by hand still has it in its last commit, and
// the start puts it back. yars serve asks before anything in the folder is
// changed: in another repository its reset would discard uncommitted work,
// and it would make .yars there. A clone of a data folder has the file too:
// refuseClone tells it. A file that is in no commit is half an init, or
// somebody's own: the reset would throw it away.
func checkDataFolder(r *gitrepo.Repo) error {
	if _, err := r.Show("HEAD", ".yars/config.yaml"); err == nil {
		return refuseClone(r.Dir)
	}
	if _, err := os.Stat(config.ConfigPath(r.Dir)); err == nil {
		if err := refuseClone(r.Dir); err != nil {
			return err
		}
		return fmt.Errorf("%s: .yars/config.yaml is not in the last commit. Commit it, and all other work there: a start puts every file back to the last commit", r.Dir)
	}
	return errNoDataFolder(r.Dir)
}

// errNoDataFolder is what yars check says of such a folder. It gives no
// advice to run yars init there, which would make another project a data
// folder.
func errNoDataFolder(dir string) error {
	return fmt.Errorf("%s is not a YARS data folder (no .yars/config.yaml)", dir)
}

// checkMigrate refuses what yars migrate has nothing to do in: a repository
// that is no data folder, and a clone of one without anything from before the
// database. It would make a database there, and with it the next start would
// take the clone for the server's folder and discard uncommitted work. A
// server's folder from before the database passes, one with a remote too.
func checkMigrate(r *gitrepo.Repo) error {
	if !exists(config.ConfigPath(r.Dir)) {
		if _, err := r.Show("HEAD", ".yars/config.yaml"); err != nil {
			return errNoDataFolder(r.Dir)
		}
	}
	err := refuseClone(r.Dir)
	if err == nil {
		return nil
	}
	items := legacyItems(r.Dir)
	ents, _ := os.ReadDir(filepath.Join(r.Dir, "engagements"))
	for _, e := range ents {
		// an engagement with a repository of its own is from after the split, also
		// one that this clone's main repository does not list: it was made after
		// the last pull, or taken off the list. One that is listed and has none
		// was not cloned
		if id := e.Name(); ownRepo(r.Dir, id) || registered(r.Dir, id) {
			items = slices.DeleteFunc(items, func(it string) bool {
				return strings.HasPrefix(it, "engagements/"+id+" (") || strings.HasPrefix(it, "engagements/"+id+"/")
			})
		}
	}
	if len(items) > 0 {
		return nil
	}
	return err
}

// cmdUse sets the default data folder (yars use <dir>), or shows it and
// where it comes from (yars use).
func cmdUse(args []string, out io.Writer) error {
	switch len(args) {
	case 0:
		f := flag.NewFlagSet("use", flag.ContinueOnError)
		dir, src, err := resolveData(f, "")
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s (from %s)\n", dir, src)
		return nil
	case 1:
	default:
		return fmt.Errorf("usage: yars use [<dir>]")
	}
	dir, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if _, err := gitrepo.Open(dir); err != nil {
		return fmt.Errorf("%s is not a YARS data folder (run yars init first)", dir)
	}
	if _, err := os.Stat(config.ConfigPath(dir)); err != nil {
		return fmt.Errorf("%s is not a YARS data folder (no .yars/config.yaml)", dir)
	}
	p, err := userConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := yaml.Marshal(userConfig{Data: dir})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "default data folder: %s (in %s)\n", dir, p)
	// the folder the next command uses, as it resolves it
	now, src, err := resolveData(flag.NewFlagSet("use", flag.ContinueOnError), "")
	if abs, aerr := filepath.Abs(now); err == nil && aerr == nil && src == dataEnv && abs != dir {
		fmt.Fprintf(out, "%s=%s overrides it: commands use %s\n", dataEnv, now, abs)
	}
	return nil
}

// knownUser fails for a name with no account, or with the database's own
// error (not blamed on the name).
func knownUser(d *db.DB, name string) error {
	_, ok, err := d.User(name)
	switch {
	case err != nil:
		return err
	case !ok:
		return fmt.Errorf("no user %s", name)
	}
	return nil
}

// cmdUnlock ends a user's login lockout: yars unlock --data <dir> <user>.
func cmdUnlock(args []string, out io.Writer) error {
	f, d, err := accountCmd("unlock", args, 1, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	name := f.Arg(0)
	if err := knownUser(d, name); err != nil {
		return err
	}
	if err := d.ClearLockout(name, cliLine("login.unlock", name, "")); err != nil {
		return err
	}
	fmt.Fprintln(out, "unlocked", name)
	return nil
}

// cmdTwoFactor turns an account's two-factor login off, for a lost phone:
// yars 2fa --data <dir> <user> off. It is turned on in Settings only. It
// works beside a running server.
func cmdTwoFactor(args []string, out io.Writer) error {
	f, d, err := accountCmd("2fa", args, 2, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	if f.Arg(1) != "off" {
		return fmt.Errorf("usage: yars 2fa --data <dir> <user> off")
	}
	name := f.Arg(0)
	if err := knownUser(d, name); err != nil {
		return err
	}
	was, err := d.DropTwoFactor(name, "", cliLine("user.2fa", name, "off"))
	if err != nil {
		return err
	}
	if !was {
		fmt.Fprintln(out, word(name), "has no two-factor login")
		return nil
	}
	fmt.Fprintf(out, "two-factor login of %s is off (their sessions ended)\n", word(name))
	return nil
}

// dataDB opens (creating if needed) the data directory's database. A new
// one (yars.db missing: deleted, or the folder copied without it) holds no
// accounts or states yet, so it takes the workflow config.yaml names and
// records it, as yars init does (workflowSetting).
func dataDB(dir string) (*db.DB, error) {
	_, err := os.Stat(db.Path(dir))
	fresh := errors.Is(err, os.ErrNotExist)
	d, err := db.Open(db.Path(dir))
	if err != nil || !fresh || fileWorkflow(dir) != config.WorkflowSimple {
		return d, err
	}
	if err := d.SetSetting(workflowSetting, config.WorkflowSimple); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// openReadOnly opens a database to look at its schema (a test replaces it).
var openReadOnly = db.OpenReadOnly

// pendingSchema reads the schema of dir's database and how many migrations
// this yars has for it, and changes nothing. A database that this yars cannot
// use is an error, as one that does not read is.
func pendingSchema(dir string) (version, pending int, err error) {
	d, err := openReadOnly(db.Path(dir))
	if err != nil {
		return 0, 0, err
	}
	defer d.Close()
	if version, pending, err = d.SchemaCheck(); err != nil {
		return 0, 0, fmt.Errorf("%s: %w", db.Path(dir), err)
	}
	return version, pending, nil
}

// commandDB is dataDB for a command, which works beside a running server. It
// never brings an older database up to date while a server holds the folder:
// that server is an older yars, and would go on in a schema it does not know.
// The lock is shared meanwhile, so none starts either. A schema that does not
// read counts as older.
func commandDB(dir string) (*db.DB, error) {
	version, pending, readErr := pendingSchema(dir)
	if errors.Is(readErr, fs.ErrNotExist) || readErr == nil && pending == 0 {
		return dataDB(dir)
	}
	release, err := shareData(dir)
	if err == nil {
		defer release()
		if !otherServer(dir) { // one from before the lock answers on its socket
			return dataDB(dir)
		}
		err = errDataLocked(dir)
	}
	switch {
	case !errors.Is(err, errLocked):
		return nil, err
	case readErr != nil:
		return nil, readErr
	}
	return nil, fmt.Errorf("a server runs on %s with an older database (schema %d, this yars writes %d): restart the server with this yars first, or run the command with the server's own; if the server is just starting, try again once it runs", dir, version, db.SchemaVersion)
}

// fileWorkflow is the workflow config.yaml in dir names, read through its
// workflow key alone (the rest of the file may be broken): standard when
// the file or the key does not read.
func fileWorkflow(dir string) string {
	var k struct {
		Workflow string `yaml:"workflow"`
	}
	b, err := os.ReadFile(config.ConfigPath(dir))
	if err != nil || yaml.Unmarshal(b, &k) != nil || k.Workflow != config.WorkflowSimple {
		return config.WorkflowStandard
	}
	return config.WorkflowSimple
}

// existingDB opens the database only when there is one (a clone has none).
func existingDB(dir string) (*db.DB, error) {
	if _, err := os.Stat(db.Path(dir)); err != nil {
		return nil, nil
	}
	return commandDB(dir)
}
