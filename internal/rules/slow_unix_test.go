//go:build unix

package rules

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

// A script that started a background process does not leave it running
// after its timeout: the whole process group is killed.
func TestScriptTimeoutKillsChildren(t *testing.T) {
	dir := t.TempDir()
	script(t, dir, "bg.sh", "sleep 30 &\necho $! > pid\nwait\n")
	r := NewRunner(dir, config.AIConfig{})
	r.ScriptTimeout = 300 * time.Millisecond
	vs := r.Script(context.Background(), Rule{ID: "s", Level: "error", Script: "bg.sh"}, doc())
	if len(vs) != 1 || !strings.Contains(vs[0].Message, "timed out") {
		t.Fatalf("got %+v", vs)
	}
	childEnds(t, dir)
}

// Neither does a script that ended by itself, with or without an error. What
// it had found counts.
func TestScriptEndKillsChildren(t *testing.T) {
	for end, want := range map[string]string{"echo '[]'": "", "echo '[{\"message\":\"m\"}]'": "m", "exit 3": "rule failed: exit status 3"} {
		dir := t.TempDir()
		script(t, dir, "bg.sh", "cat >/dev/null\nsleep 30 >/dev/null 2>&1 &\necho $! > pid\n"+end+"\n")
		got := ""
		for _, v := range NewRunner(dir, config.AIConfig{}).Script(t.Context(), Rule{ID: "s", Level: "error", Script: "bg.sh"}, doc()) {
			got += v.Message
		}
		if got != want {
			t.Errorf("%s: %q, want %q", end, got, want)
		}
		childEnds(t, dir)
	}
}

// childEnds waits for the end of the process whose number a script wrote to
// pid in dir.
func childEnds(t *testing.T, dir string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Errorf("the script's child %d still runs after the script", pid)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}
