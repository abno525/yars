package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

// yars token revoke says what it revoked. A number that is no token of the
// account revokes none and fails, 0 too: it does not mean every token.
func TestTokenRevokeSaysWhat(t *testing.T) {
	dir := accounts(t, false, "ann", "bob")
	d := openDB(t, dir)
	for _, name := range []string{"ann", "bob", "bob", "bob"} { // #1, then #2 to #4
		if code, _, e := yars(t, "", "token", "add", "--data", dir, name); code != 0 {
			t.Fatal(e)
		}
	}
	left := func() (n int) {
		ts, err := d.Tokens()
		if err != nil {
			t.Fatal(err)
		}
		return len(ts)
	}
	for id, want := range map[string]string{
		"0":  "yars: --id: 0 is no token's number (yars token list shows them)\n",
		"-2": "yars: --id: -2 is no token's number (yars token list shows them)\n",
		"1":  "yars: no token 1\n", // ann's
		"99": "yars: no token 99\n",
	} {
		if code, out, e := yars(t, "", "token", "revoke", "--data", dir, "--id", id, "bob"); code != 1 || out != "" || e != want {
			t.Errorf("--id %s: exit %d %q %q", id, code, out, e)
		}
	}
	if n := left(); n != 4 {
		t.Fatalf("%d tokens are left of 4", n)
	}
	for _, c := range []struct {
		args []string
		want string
		left int
	}{
		{[]string{"--id", "3", "bob"}, "revoked token #3 of bob\n", 3},
		{[]string{"bob"}, "revoked 2 tokens of bob: #2, #4\n", 1},
		{[]string{"bob"}, "bob has no tokens\n", 1},
		{[]string{"ann"}, "revoked 1 token of ann: #1\n", 0},
	} {
		code, out, e := yars(t, "", append([]string{"token", "revoke", "--data", dir}, c.args...)...)
		if code != 0 || out != c.want || e != "" || left() != c.left {
			t.Errorf("%v: exit %d %q %q, %d left", c.args, code, out, e, left())
		}
	}
}

// yars token add --name takes 64 characters at most, as the website does.
func TestTokenAddNameLength(t *testing.T) {
	dir := accounts(t, false, "ann")
	if code, out, e := yars(t, "", "token", "add", "--data", dir, "--name", strings.Repeat("ä", 65), "ann"); code != 1 || out != "" || e != "yars: token name: at most 64 characters\n" {
		t.Errorf("65 characters: exit %d %q %q", code, out, e)
	}
	if code, _, e := yars(t, "", "token", "add", "--data", dir, "--name", strings.Repeat("ä", 64), "ann"); code != 0 {
		t.Errorf("64 characters: exit %d %q", code, e)
	}
}

// yars token list lists every token. A name is refused: the list would not be
// of that account alone.
func TestTokenListTakesNoName(t *testing.T) {
	dir := accounts(t, false, "ann")
	code, out, e := yars(t, "", "token", "list", "--data", dir, "ann")
	if code != 2 || out != "" || e != "yars: usage: yars token list --data <dir>\n" {
		t.Errorf("exit %d %q %q", code, out, e)
	}
}

// yars token list that cannot read the tokens says so: an empty list would say
// that there are none.
func TestTokenListFails(t *testing.T) {
	dir := accounts(t, false, "ann")
	if _, err := openDB(t, dir).Exec("ALTER TABLE tokens RENAME TO gone"); err != nil {
		t.Fatal(err)
	}
	if code, out, e := yars(t, "", "token", "list", "--data", dir); code != 1 || out != "" || !strings.Contains(e, "no such table") {
		t.Errorf("exit %d %q %q", code, out, e)
	}
}

// yars token add gives a token 90 days unless told otherwise: --days N,
// --expires <date> (to the end of that day, UTC) or --expires never. A date
// that is past or does not read, and both flags together, make no token.
// The printed line names the expiry.
func TestTokenAddExpiry(t *testing.T) {
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	d.AddUser(config.User{Username: "bob", Role: "reviewer"})
	expiry := func(args ...string) (string, string) {
		t.Helper()
		var out bytes.Buffer
		before, _ := d.UserTokens("bob")
		if code, err := cmdToken(append(append([]string{"add", "--data", dir}, args...), "bob"), &out); code != 0 || err != nil {
			t.Fatalf("%v: code %d err %v", args, code, err)
		}
		after, _ := d.UserTokens("bob")
		if len(after) != len(before)+1 {
			t.Fatalf("%v: %d tokens, were %d", args, len(after), len(before))
		}
		newest := after[0]
		for _, tk := range after {
			if tk.ID > newest.ID {
				newest = tk
			}
		}
		return newest.Expires, out.String()
	}
	days := func(exp string) float64 {
		t.Helper()
		at, err := time.Parse(time.RFC3339, exp)
		if err != nil {
			t.Fatalf("expiry %q: %v", exp, err)
		}
		return time.Until(at).Hours() / 24
	}
	// no flag: 90 days
	exp, out := expiry()
	if n := days(exp); n < 89.9 || n > 90.1 {
		t.Fatalf("the default expiry is %.1f days ahead (%q)", n, exp)
	}
	if !strings.Contains(out, "expires "+exp[:10]) {
		t.Fatalf("the output does not name the expiry: %q", out)
	}
	if exp, _ := expiry("--days", "7"); days(exp) < 6.9 || days(exp) > 7.1 {
		t.Fatalf("--days 7: %q", exp)
	}
	if exp, _ := expiry("--days", "36500"); days(exp) < 36499.9 || days(exp) > 36500.1 {
		t.Fatalf("--days 36500: %q", exp)
	}
	// never is asked for in words
	for _, args := range [][]string{{"--expires", "never"}, {"--days", "0"}} {
		if exp, out := expiry(args...); exp != "" || !strings.Contains(out, "never expires") {
			t.Fatalf("%v: expiry %q, output %q", args, exp, out)
		}
	}
	day := time.Now().UTC().AddDate(0, 0, 10).Format("2006-01-02")
	if exp, out := expiry("--expires", day); exp != day+"T23:59:59Z" || !strings.Contains(out, "expires "+day) {
		t.Fatalf("--expires %s: %q, output %q", day, exp, out)
	}
	today := time.Now().UTC().Format("2006-01-02")
	if exp, _ := expiry("--expires", today); exp != today+"T23:59:59Z" {
		t.Fatalf("--expires today: %q", exp)
	}
	n, _ := d.UserTokens("bob")
	for want, args := range map[string][]string{
		"is in the past":            {"--expires", "2020-01-01"},
		"a date (YYYY-MM-DD)":       {"--expires", "tomorrow"},
		"--days or --expires":       {"--days", "7", "--expires", day},
		"--days: 0 or more":         {"--days", "-3"},
		"a date (YYYY-MM-DD) or ne": {"--expires", ""},
		"--days: at most 36500":     {"--days", "36501"},
		// more nanoseconds than an int64 holds: the sum would be a day long past
		"--days: at most 36500 (": {"--days", "106752"},
	} {
		var out bytes.Buffer
		code, err := cmdToken(append(append([]string{"add", "--data", dir}, args...), "bob"), &out)
		if code != 2 || err == nil || !strings.Contains(err.Error(), want) || strings.Contains(out.String(), "yars_") {
			t.Errorf("%v: code %d err %v, output %q", args, code, err, out.String())
		}
	}
	if after, _ := d.UserTokens("bob"); len(after) != len(n) {
		t.Fatalf("a refused command made a token: %d, were %d", len(after), len(n))
	}
}
