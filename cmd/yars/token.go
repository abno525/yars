package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// cmdToken manages MCP and Git tokens: yars token add|list|revoke --data <dir> [<user>]
func cmdToken(args []string, out io.Writer) (int, error) {
	if len(args) == 0 {
		return 2, errors.New(tokenUsage)
	}
	switch args[0] {
	case "add", "list", "revoke":
	default: // before the data folder is opened: a typo makes no database
		return 2, fmt.Errorf("unknown token command %q", args[0])
	}
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	data := dataFlag(fs)
	kind := fs.String("kind", db.TokenMCP, "add: mcp (the /mcp endpoint) or git (git over HTTP, as the password)")
	scopes := fs.String("scopes", db.ScopeAll, "add: all, read, or actions ("+strings.Join(db.TokenActions, ",")+"; the simple workflow has no submit, sign_off or reviewers); a git token only reads")
	name := fs.String("name", "", "add: a name for the token")
	engs := fs.String("engagements", "", "add: comma-separated engagement ids (default: all)")
	days := fs.Int("days", tokenDays, "add: expires after this many days (0 = never)")
	expires := fs.String("expires", "", "add: expires at the end of this day, YYYY-MM-DD in UTC, or never (instead of --days)")
	id := fs.Int64("id", 0, "revoke: only this token (default: every token of the user)")
	fs.SetOutput(out)
	if err := fs.Parse(args[1:]); err != nil {
		return 2, err
	}
	expiry := ""
	switch args[0] { // a mistake in the command line changes nothing
	case "add":
		var err error
		if expiry, err = tokenExpiry(*days, *expires, flagGiven(fs, "days"), flagGiven(fs, "expires"), time.Now().UTC()); err != nil {
			return 2, err
		}
	case "list":
		if fs.NArg() != 0 { // the list is of every account
			return 2, errors.New("usage: yars token list --data <dir>")
		}
	case "revoke":
		if flagGiven(fs, "id") && *id < 1 { // not every token: a script's variable can be 0
			return 1, fmt.Errorf("--id: %d is no token's number (yars token list shows them)", *id)
		}
	}
	r, err := openServerData(fs, *data)
	if err != nil {
		return 2, err
	}
	// before anything in the folder is changed: it can refuse
	d, err := commandDB(r.Dir)
	if err != nil {
		return 1, err
	}
	defer d.Close()
	if err := ensureIgnored(r); err != nil {
		return 1, err
	}
	tk := auth.NewTokens(d)
	tk.Logger = termLogger()
	switch args[0] {
	case "list":
		tokens, err := tk.List()
		if err != nil {
			return 1, err
		}
		for _, t := range tokens {
			e := strings.Join(t.Engagements, ",")
			if e == "" {
				e = "all"
			}
			exp := t.Expires
			if exp == "" {
				exp = "never"
			}
			fmt.Fprintf(out, "%d\t%s\t%s\t…%s\t%s\tscopes %s\tengagements %s\texpires %s\tcreated %s\n",
				t.ID, t.User, t.Kind, t.Last4, t.Name, strings.Join(t.Scopes, ","), e, exp, t.Created)
		}
		return 0, nil
	case "add", "revoke":
		if fs.NArg() != 1 {
			return 2, fmt.Errorf("usage: yars token %s --data <dir> [flags] <user>", args[0])
		}
		user := fs.Arg(0)
		if _, ok, err := d.User(user); err != nil {
			return 1, err
		} else if !ok { // a typo in revoke must not look like success
			return 1, fmt.Errorf("unknown user %s", user)
		}
		if args[0] == "revoke" {
			if flagGiven(fs, "id") {
				if err := tk.RevokeID("cli", *id, user, ""); err != nil {
					return 1, err
				}
				fmt.Fprintf(out, "revoked token #%d of %s\n", *id, word(user))
				return 0, nil
			}
			had, err := d.UserTokens(user)
			if err == nil {
				err = tk.Revoke("cli", user)
			}
			if err != nil {
				return 1, err
			}
			if len(had) == 0 {
				fmt.Fprintln(out, word(user), "has no tokens")
				return 0, nil
			}
			var ids []string
			for _, t := range had {
				ids = append(ids, fmt.Sprintf("#%d", t.ID))
			}
			fmt.Fprintf(out, "revoked %s of %s: %s\n", count(len(had), "token"), word(user), strings.Join(ids, ", "))
			return 0, nil
		}
		spec := db.TokenSpec{Name: *name, Kind: *kind, Scopes: splitList(*scopes)}
		if spec.Kind == db.TokenGit {
			spec.Scopes = []string{db.ScopeRead} // a clone is for reading
		}
		for _, sc := range []string{"reviewers", "submit", "sign_off"} {
			if !slices.Contains(spec.Scopes, sc) {
				continue
			}
			// the simple workflow (the database's workflow setting, which
			// yars init writes) has no reviewers, no submit and no sign-off,
			// so no scope for them: Settings › Tokens offers none either
			if w, err := d.Setting(workflowSetting); err != nil {
				return 1, err
			} else if w == config.WorkflowSimple {
				if sc == "reviewers" {
					return 1, errors.New("token scope reviewers: the simple workflow has no reviewers")
				}
				return 1, fmt.Errorf("token scope %s: the simple workflow has no %s", sc, strings.ReplaceAll(sc, "_", "-"))
			}
		}
		spec.Engagements = splitList(*engs)
		spec.Expires = expiry
		tok, info, err := tk.Create("cli", user, spec)
		if err != nil {
			return 1, err
		}
		until := "never expires"
		if info.Expires != "" {
			until = "expires " + strings.Replace(info.Expires, "T", " ", 1)
		}
		fmt.Fprintf(out, "token #%d for %s (%s; %s; shown once; active immediately):\n%s\n", info.ID, user, info.Kind, until, tok)
		return 0, nil
	}
	return 2, fmt.Errorf("unknown token command %q", args[0])
}

// tokenDays is how long a token of yars token add lives when no flag says
// otherwise: the choice Settings › Tokens › New token starts with.
const tokenDays = 90

// maxTokenDays is a hundred years. Far beyond it (292 years) a duration does
// not hold the days, and the expiry would be in the past.
const maxTokenDays = 36500

// tokenExpiry is the expiry yars token add stores (RFC 3339, "" for
// never): --days N from now (the default, tokenDays; 0 is never), or
// --expires, a day (YYYY-MM-DD, to its end in UTC) or never. Both flags
// together, a day that is past and one that does not read are refused.
func tokenExpiry(days int, expires string, daysGiven, expiresGiven bool, now time.Time) (string, error) {
	switch {
	case daysGiven && expiresGiven:
		return "", errors.New("give --days or --expires, not both")
	case expiresGiven && expires == "never":
		return "", nil
	case expiresGiven:
		day, err := time.Parse("2006-01-02", expires)
		if err != nil {
			return "", fmt.Errorf("--expires: %q is not a date (YYYY-MM-DD) or never", expires)
		}
		end := day.Add(24*time.Hour - time.Second)
		if end.Before(now) {
			return "", fmt.Errorf("--expires: %s is in the past", expires)
		}
		return end.Format(time.RFC3339), nil
	case days < 0:
		return "", errors.New("--days: 0 or more (0 = never)")
	case days > maxTokenDays:
		return "", fmt.Errorf("--days: at most %d (0 = never)", maxTokenDays)
	case days == 0:
		return "", nil
	}
	return now.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339), nil
}

// splitList splits a comma-separated flag value (empty items dropped).
func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
