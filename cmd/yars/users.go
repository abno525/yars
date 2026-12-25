package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// lastAdmin words the database's refusal to leave no admin who can sign in
// (db.ErrLastAdmin) for the command line: who, what stays (as Admin › Users
// says "Your own admin flag stays"), and the way on. There is no flag to
// pass the rule: another account gets the admin flag first. Any other error
// is returned as it is.
func lastAdmin(err error, name, stays string) error {
	if errors.Is(err, db.ErrLastAdmin) {
		return fmt.Errorf("%s is the last admin: %s (first: yars admin <user> on)", name, stays)
	}
	return err
}

// cmdUsers lists the accounts, one on a line, the fields separated by tabs:
// the username, the role (not in the simple workflow, which has none),
// admin or -, enabled or disabled, when it was made, and 2fa (two-factor
// login is on) or -.
//
//	yars users --data <dir>
//
// It only reads: no audit row, nothing committed to the main repository and
// no database made where there is none. Neither the email (free text of
// yars useradd --email) nor the password hash is printed.
func cmdUsers(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("users", flag.ContinueOnError)
	data := dataFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: yars users --data <dir>")
	}
	r, err := openData(fs, *data)
	if err != nil {
		return err
	}
	d, err := existingDB(r.Dir)
	if err != nil {
		return err
	}
	if d == nil {
		return fmt.Errorf("%s has no database", r.Dir)
	}
	defer d.Close()
	simple, err := simpleData(d)
	if err != nil {
		return err
	}
	users, err := d.Users()
	if err != nil {
		return err
	}
	for _, u := range users {
		admin, state := "-", "enabled"
		if u.IsAdmin {
			admin = "admin"
		}
		if u.Disabled {
			state = "disabled"
		}
		line := word(u.Username) + "\t"
		if !simple {
			line += word(u.Role) + "\t"
		}
		factor := "-"
		if u.TwoFactor {
			factor = "2fa"
		}
		fmt.Fprintln(out, line+admin+"\t"+state+"\tcreated "+word(u.Created)+"\t"+factor)
	}
	return nil
}

// cliLine is the line in the audit log of a command that changes an account:
// it is stored with the change or neither is.
func cliLine(action, name, detail string) db.Line {
	return db.Line{Actor: "cli", Action: action, Target: name, Detail: detail}
}

// cmdDisabled disables an account (on) or enables it again:
//
//	yars disable --data <dir> <user>
//	yars enable --data <dir> <user>
//
// It is the write Admin › Users makes (db.SetDisabled), so it works beside
// a running server: disabling ends the account's sessions at once, its
// tokens are refused while it is disabled, and its open pages stop updating
// at their next heartbeat. The last admin who can sign in is not disabled.
func cmdDisabled(on bool, args []string, out io.Writer) error {
	cmd, action, done := "enable", "user.enable", "enabled"
	if on {
		cmd, action, done = "disable", "user.disable", "disabled"
	}
	fs, d, err := accountCmd(cmd, args, 1, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	name := fs.Arg(0)
	if err := d.SetDisabled(name, on, cliLine(action, name, "")); err != nil {
		return lastAdmin(err, name, "the account stays enabled")
	}
	fmt.Fprintln(out, done, word(name))
	return nil
}

// accountCmd parses "--data <dir> <args…>" (want positional arguments) and
// opens the data directory's database.
func accountCmd(name string, args []string, want int, setup func(*flag.FlagSet)) (*flag.FlagSet, *db.DB, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	data := dataFlag(fs)
	if setup != nil {
		setup(fs)
	}
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if fs.NArg() != want {
		return nil, nil, fmt.Errorf("wrong arguments; see yars help")
	}
	r, err := openServerData(fs, *data)
	if err != nil {
		return nil, nil, err
	}
	if err := ensureIgnored(r); err != nil {
		return nil, nil, err
	}
	d, err := dataDB(r.Dir)
	return fs, d, err
}

// errNoRoles refuses a role in the simple workflow, where every account is
// stored as a director and only the admin flag tells accounts apart.
var errNoRoles = errors.New("the simple workflow has no roles")

// simpleRole is an account's role in the simple workflow: director, with
// --role director or without --role (given: whether it was set); any other
// role is refused.
func simpleRole(given bool, role string) (string, error) {
	if given && role != "director" {
		return "", errNoRoles
	}
	return "director", nil
}

// flagGiven reports whether the command line set the flag name.
func flagGiven(fs *flag.FlagSet, name string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	return given
}

// simpleData reports whether the data folder was set up with the simple
// workflow, as its database records it (workflowSetting).
func simpleData(d *db.DB) (bool, error) {
	w, err := d.Setting(workflowSetting)
	return w == config.WorkflowSimple, err
}

// hiddenLine reads a line from a terminal without showing it; typed is
// false when in is no terminal (a test replaces it).
var hiddenLine = termLine

// readPassword reads the new password of useradd and passwd and returns its
// hash. On a terminal it is typed twice and not shown (typed true). Piped,
// it is the first line of in: such a password passed through a shell line
// or a script, so the caller makes the account set a new one.
func readPassword(in io.Reader, out io.Writer) (hash string, typed bool, err error) {
	fmt.Fprint(out, "password: ")
	pw, typed, err := hiddenLine(in)
	if err != nil {
		return "", typed, err
	}
	if !typed {
		line, rerr := bufio.NewReader(in).ReadString('\n')
		if pw = strings.TrimRight(line, "\r\n"); pw == "" {
			return "", false, fmt.Errorf("empty password (%v)", rerr)
		}
	} else if pw == "" {
		return "", true, errors.New("empty password")
	}
	if p := auth.PasswordProblem(pw); p != "" { // as the website asks
		return "", typed, errors.New("password: " + p)
	}
	if typed {
		fmt.Fprint(out, "\nrepeat password: ")
		again, _, err := hiddenLine(in)
		if err != nil {
			return "", true, err
		}
		if again != pw {
			return "", true, errors.New("the two passwords differ")
		}
	}
	hash, err = auth.HashPassword(pw)
	return hash, typed, err
}

func cmdUseradd(args []string, in io.Reader, out io.Writer) error {
	var role, email *string
	var admin *bool
	fs, d, err := accountCmd("useradd", args, 1, func(fs *flag.FlagSet) {
		role = fs.String("role", "pentester", "pentester|reviewer|director")
		email = fs.String("email", "", "email for git authorship")
		admin = fs.Bool("admin", false, "may open the admin pages")
	})
	if err != nil {
		return err
	}
	defer d.Close()
	name := fs.Arg(0)
	simple, err := simpleData(d)
	if err != nil {
		return err
	}
	if simple {
		if *role, err = simpleRole(flagGiven(fs, "role"), *role); err != nil {
			return err
		}
	}
	if !config.ValidRole(*role) {
		return fmt.Errorf("invalid role %q (want %s)", *role, strings.Join(config.Roles, ", "))
	}
	if !store.ValidID(name) {
		return fmt.Errorf("invalid username %q", name)
	}
	if *email = strings.TrimSpace(*email); *email != "" && !config.ValidEmail(*email) { // as the website asks
		return fmt.Errorf("invalid email %q (want an address alone, such as bob@example.com)", *email)
	}
	if _, ok, err := d.User(name); err != nil {
		return err
	} else if ok {
		return fmt.Errorf("user %s already exists", name)
	}
	hash, typed, err := readPassword(in, out)
	if err != nil {
		return err
	}
	detail := "role " + *role
	if *admin {
		detail += ", admin"
	}
	if simple { // no roles to name: the admin flag only
		detail = ""
		if *admin {
			detail = "admin"
		}
	}
	// a piped password is a temporary one, the first admin's too
	u := config.User{Username: name, Email: *email, Role: *role, PasswordHash: hash, IsAdmin: *admin, MustChange: !typed}
	if err := d.AddUser(u, cliLine("user.add", name, detail)); err != nil {
		return err
	}
	switch {
	case simple && *admin:
		fmt.Fprintln(out, "\nadded", name, "(admin)")
	case simple:
		fmt.Fprintln(out, "\nadded", name)
	case *admin:
		fmt.Fprintln(out, "\nadded", name, "as", *role, "(admin)")
	default:
		fmt.Fprintln(out, "\nadded", name, "as", *role)
	}
	if !typed {
		fmt.Fprintln(out, "the first login asks for a new password")
	}
	return nil
}

// cmdAdmin turns the admin flag on or off: yars admin --data <dir> <user> on|off
func cmdAdmin(args []string, out io.Writer) error {
	fs, d, err := accountCmd("admin", args, 2, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	on := fs.Arg(1) == "on"
	if !on && fs.Arg(1) != "off" {
		return fmt.Errorf("usage: yars admin --data <dir> <user> on|off")
	}
	if err := d.SetAdmin(fs.Arg(0), on, cliLine("user.admin", fs.Arg(0), fs.Arg(1))); err != nil {
		return lastAdmin(err, fs.Arg(0), "the admin flag stays")
	}
	fmt.Fprintln(out, fs.Arg(0), "admin", fs.Arg(1))
	return nil
}

func cmdPasswd(args []string, in io.Reader, out io.Writer) error {
	fs, d, err := accountCmd("passwd", args, 1, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	if _, ok, err := d.User(fs.Arg(0)); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("no user %s", fs.Arg(0))
	}
	hash, typed, err := readPassword(in, out)
	if err != nil {
		return err
	}
	// a piped password is a temporary one (ResetPassword); one typed here
	// leaves the account's need for a new password as it was
	set := d.ResetPassword
	if typed {
		set = d.SetPassword
	}
	if err := set(fs.Arg(0), hash, cliLine("user.password", fs.Arg(0), "")); err != nil {
		return err
	}
	fmt.Fprintln(out, "\npassword changed for", fs.Arg(0))
	if !typed {
		fmt.Fprintln(out, "the next login asks for a new password")
	}
	return nil
}

func cmdRole(args []string, out io.Writer) error {
	fs, d, err := accountCmd("role", args, 2, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	if simple, err := simpleData(d); err != nil {
		return err
	} else if simple {
		return errNoRoles
	}
	if err := d.SetRole(fs.Arg(0), fs.Arg(1), cliLine("user.role", fs.Arg(0), fs.Arg(1))); err != nil {
		return err
	}
	fmt.Fprintln(out, fs.Arg(0), "is now", fs.Arg(1))
	return nil
}

func cmdUserdel(args []string, out io.Writer) error {
	fs, d, err := accountCmd("userdel", args, 1, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	gone, err := d.DeleteUserReport(fs.Arg(0), cliLine("user.delete", fs.Arg(0), ""))
	if err != nil {
		return lastAdmin(err, fs.Arg(0), "the account stays")
	}
	fmt.Fprintln(out, "deleted", fs.Arg(0), "(their sessions and API tokens too)")
	// the reviews the account was still to do went with it
	if detail := gone.Detail(); detail != "" {
		fmt.Fprintln(out, detail)
	}
	if len(gone.Unreviewed) > 0 {
		// IDs only; each needs a reviewer before it can be approved
		fmt.Fprintln(out, "in verification without a reviewer:", strings.Join(gone.Unreviewed, ", "))
	}
	if len(gone.SignedOnly) > 0 {
		// a sign-off an edit voided since still stands in its row: such a
		// finding needs another reviewer too
		fmt.Fprintln(out, "in verification, signed off only by deleted accounts:", strings.Join(gone.SignedOnly, ", "))
	}
	return nil
}
