// Command yars: git-backed pentest findings tracker. Finding content lives
// in git; accounts, workflow state and chat in .yars/yars.db (server only).
// yars help lists the commands (usageText).
//
// Flags come before the other arguments. Without --data, a command works
// on $YARS_DATA, else the folder set with yars use (data: in
// $XDG_CONFIG_HOME/yars/config.yaml, or ~/.config/yars/config.yaml), else
// the current folder. seed and restore always need --data; the --data of mcp
// and new is a local clone (default: the current folder).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
)

var system = gitrepo.Author{Name: "yars", Email: "yars@yars.local"}

var errStopped = errors.New("stopped")

// untilStopped ends its context at a Ctrl-C or a SIGTERM, for a command that
// runs scripts or pandoc: the signal alone would end yars and leave them
// running (program.Command). A second one ends yars as it always does. done
// goes back to that too.
func untilStopped() (ctx context.Context, done func()) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// termLogger is the logger of a command run at a terminal (export, lint,
// mcp): what the store and the rules would write to the service log of yars
// serve (a finding or an engagement skipped because it does not read) goes
// to stderr as text, warnings and errors only. The command's own answers
// stay plain lines on stdout and stderr.
func termLogger() *slog.Logger { return logs.New(os.Stderr, logs.Text, slog.LevelWarn) }

// The usage lines of the commands that answer -h without a flag set.
const (
	tokenUsage   = "usage: yars token add|list|revoke --data <dir> [<user>]"
	hookUsage    = "usage: yars hook pre-receive --data <dir> | yars hook install [--data <clone>]"
	useUsage     = "usage: yars use [<dir>]"
	versionUsage = "usage: yars version"
)

// usageText is what yars help prints, and what a command line that names no
// command, or an unknown one, gets on stderr.
const usageText = `usage (flags first; --data defaults to $YARS_DATA, then yars use, then .):
  yars help   (this text; also -h and --help. yars <command> -h lists the command's flags)
  yars version   (also --version)
  yars init [--simple] <dir>   (--simple: draft → complete → reported, no roles; fixed after init)
  yars use [<dir>]   (set the default data folder, or show it)
  yars serve --data <dir> [--addr :8080] [--tls-cert <file> --tls-key <file>] [--https] [--log-level debug|info|warn|error]
  yars status --data <dir>   (what the running server does now; run it as the server's account)
  yars check --data <dir>   (config, database, repositories, rules, destinations, brands and languages, read-only, beside a running server too; exit 1: problems)
  yars users --data <dir>   (the accounts: name, role, admin, disabled, created, 2fa)
  yars useradd --data <dir> --role pentester|reviewer|director [--email e] [--admin] <user>   (no --role in the simple workflow)
  yars admin --data <dir> <user> on|off
  yars disable --data <dir> <user>   (no login, sessions end, tokens refused; the name and the work stay)
  yars enable --data <dir> <user>
      (admin off, disable, userdel: refused for the last admin who can sign in)
  yars passwd --data <dir> <user>
      (useradd, passwd: the password is asked twice on a terminal; a piped one must be changed at the next login)
  yars role --data <dir> <user> pentester|reviewer|director   (not in the simple workflow)
  yars userdel --data <dir> <user>   (the name stays taken for good; yars disable keeps the account)
  yars unlock --data <dir> <user>   (end a login lockout)
  yars 2fa --data <dir> <user> off   (a lost phone: the password alone logs in again, sessions end)
  yars token add --data <dir> [--kind mcp|git] [--scopes all|read|a,b] [--engagements e1,e2] [--days N | --expires YYYY-MM-DD|never] [--name n] <user>   (90 days without either; --days 0 = never)
  yars token list --data <dir>
  yars token revoke --data <dir> [--id N] <user>
  yars migrate --data <dir>
  yars backup --data <dir> [--key] [--work <dir>] --out <file.zip>   (--work: an existing folder for the working copies; default: beside --out, or in the data folder when backups are encrypted)
  yars restore --from <file.zip> [--backup-key <file>] --data <new dir>   (--backup-key: the key file of an encrypted backup)
  yars keygen --out <file>   (make a backup key, on your own machine: the file opens the backups encrypted to it; prints its public key)
  yars lint --data <dir> [--all] [eng[/finding]]
  yars lint --staged [--all] [--warn-only] [--data <engagement clone>]   (the server checks what is being committed, with --all also by scripts and AI rules; exit 1: errors, 3: not checked)
  yars hook install [--data <clone>]   (a pre-commit hook in every engagement of the clone)
  yars new [--data <engagement clone>] [--template <slug> [--host <host>] [--url <url>]] [--id F-014] "<title>"   (a new finding's file, under a number the server reserves for you; --id: under this one, without the server; exit 1: refused, 3: not asked)
  yars new [--data <engagement clone>] --count 5   (reserve numbers only)
  yars export --data <dir> --exporter <id> [--out <file>] [--force] [--mark --as <user>] <eng> [<finding>…]   (--force: replace the file; --mark: set the findings reported, as this account)
  yars mcp --data <clone> --user <name>
  yars seed [--simple] --data <new dir> [--engagements 2] [--findings 20] [--messages 50]   (development data; prints the accounts' password)
`

// errUsage is a command line the usage text answers best: main prints the
// text on stderr and exits 2.
var errUsage = errors.New("wrong arguments; see yars help")

// serverSide reports whether a command (args: its name and what follows)
// works on the server's data folder, where everything it and its git child
// processes write is the service user's alone (privateUmask). The commands
// of a user's own clone (mcp, lint, new, hook install, use) keep the user's umask.
func serverSide(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "hook":
		return len(args) > 1 && args[1] == "pre-receive"
	case "init", "serve", "useradd", "passwd", "role", "userdel", "admin", "unlock", "2fa", "token",
		"users", "disable", "enable", "migrate", "backup", "restore", "seed", "export":
		return true
	}
	return false
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

// run is the command line: args without the program's name, the command's
// input, its answer (out) and what it says beside it (errOut: prompts,
// mistakes). It returns the exit code: 0, 1 for a command that failed, 2
// for a command line that is wrong, or the command's own.
func run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errOut, usageText)
		return 2
	}
	// help and the version are answered first: they need no data folder, no
	// database and no git, and make none
	switch args[0] {
	case "help", "-h", "--help", "-help":
		fmt.Fprint(out, usageText)
		return 0
	case "--version", "-version":
		args = append([]string{"version"}, args[1:]...)
	}
	if serverSide(args) {
		privateUmask()
	}
	name, rest := args[0], args[1:]
	// the commands that read no flags of their own answer -h here, before
	// anything is opened
	if len(rest) > 0 && (rest[0] == "-h" || rest[0] == "--help" || rest[0] == "-help") {
		if u, ok := map[string]string{"use": useUsage, "version": versionUsage, "hook": hookUsage, "token": tokenUsage}[name]; ok {
			fmt.Fprintln(out, u)
			return 0
		}
	}
	var err error
	code := -1 // the command's own exit code; none: 1 when it failed
	switch name {
	case "version":
		err = cmdVersion(rest, out)
	case "init":
		err = cmdInitOut(rest, out)
	case "useradd":
		err = cmdUseradd(rest, in, errOut)
	case "passwd":
		err = cmdPasswd(rest, in, errOut)
	case "role":
		err = cmdRole(rest, errOut)
	case "userdel":
		err = cmdUserdel(rest, errOut)
	case "admin":
		err = cmdAdmin(rest, errOut)
	case "unlock":
		err = cmdUnlock(rest, out)
	case "2fa":
		err = cmdTwoFactor(rest, out)
	case "users":
		err = cmdUsers(rest, out)
	case "disable":
		err = cmdDisabled(true, rest, out)
	case "enable":
		err = cmdDisabled(false, rest, out)
	case "use":
		err = cmdUse(rest, out)
	case "migrate":
		err = cmdMigrate(rest, out)
	case "backup":
		err = cmdBackup(rest, out)
	case "restore":
		err = cmdRestore(rest, out)
	case "keygen":
		err = cmdKeygen(rest, out, errOut)
	case "serve":
		err = cmdServe(rest)
	case "status":
		err = cmdStatus(rest, out)
	case "check":
		code, err = cmdCheck(rest, out)
	case "export":
		code, err = cmdExport(rest, out)
	case "mcp":
		err = runMCP(rest, in, out)
	case "token":
		code, err = cmdToken(rest, out)
	case "hook":
		if len(rest) > 0 && rest[0] == "install" {
			err = cmdHookInstall(rest[1:], out)
			break
		}
		code = cmdHook(rest, in, errOut)
	case "seed":
		err = cmdSeed(rest, out)
	case "lint":
		code, err = cmdLint(rest, out)
	case "new":
		code, err = cmdNew(rest, out)
	default:
		// the word is the caller's text: quoted, so it cannot write to the terminal
		fmt.Fprintf(errOut, "yars: unknown command %q\n", name)
		err = errUsage
	}
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0 // <command> -h: the flag list was printed, and that was the answer
	case errors.Is(err, errUsage):
		fmt.Fprint(errOut, usageText)
		return 2
	}
	if err != nil {
		fmt.Fprintln(errOut, "yars:", err)
	}
	switch {
	case code >= 0:
		return code
	case err != nil:
		return 1
	}
	return 0
}
