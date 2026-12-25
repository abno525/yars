// Package testgit runs git for the tests, and fails a test whose git fails.
//
// Only _test.go files import it. A commit needs no setting of the machine:
// the identity is given, and nothing is signed or asked for.
package testgit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// command is git in dir (the current folder for "") as user.
func command(dir, user string, args []string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=" + user, "-c", "user.email=" + user + "@yars.local", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	return cmd
}

// Run runs git in dir and returns what it wrote to stdout, trimmed. A
// failure ends the test.
func Run(t testing.TB, dir string, args ...string) string {
	t.Helper()
	return As(t, dir, "test", args...)
}

// As is Run with user as the author: user@yars.local is the address the
// push rules expect of an account that has set none.
func As(t testing.TB, dir, user string, args ...string) string {
	t.Helper()
	cmd := command(dir, user, args)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		said := stderr.String()
		if said == "" { // commit says on stdout that there is nothing to commit
			said = stdout.String()
		}
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, said)
	}
	return strings.TrimSpace(stdout.String())
}

// Try is for a git that may fail, and for a place where the test must not
// end (a callback that holds a lock). It returns stdout and stderr together,
// untrimmed; the error holds them too.
func Try(dir string, args ...string) (string, error) {
	return TryAs(dir, "test", args...)
}

// TryAs is Try with user as the author.
func TryAs(dir, user string, args ...string) (string, error) {
	out, err := command(dir, user, args).CombinedOutput()
	if err != nil {
		err = fmt.Errorf("git %v in %s: %w\n%s", args, dir, err, out)
	}
	return string(out), err
}

// Has reports whether the repository in dir holds the object with this full
// ID. A git that fails for another reason ends the test: it is no answer.
func Has(t testing.TB, dir, id string) bool {
	t.Helper()
	_, err := Try(dir, "cat-file", "-e", id)
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
		t.Fatal(err)
	}
	return err == nil
}
