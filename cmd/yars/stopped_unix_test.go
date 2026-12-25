//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A Ctrl-C ends an export and a check with the script they run, and the
// command says so.
func TestCtrlCStopsScripts(t *testing.T) {
	dir := exportFixture2(t)
	pids := t.TempDir()
	hang := func(name string) string {
		return "#!/bin/sh\necho $$ > " + filepath.Join(pids, "new") + "\nmv " + filepath.Join(pids, "new") + " " + filepath.Join(pids, name) + "\nsleep 30\n"
	}
	if err := os.MkdirAll(filepath.Join(dir, ".yars", "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, ".yars", "exporters", "hang.yaml"), "name: Hang\ntype: script\nscript: hang.sh\nextension: json\nstatuses: [complete]\n")
	writeTestFile(t, filepath.Join(dir, ".yars", "rules", "hang.yaml"), "- id: hang\n  level: error\n  message: Hangs\n  script: hang.sh\n")
	for _, d := range []string{"exporters", "rules"} {
		if err := os.WriteFile(filepath.Join(dir, ".yars", d, "hang.sh"), []byte(hang(d)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for what, c := range map[string]struct {
		run  func(*bytes.Buffer) (int, error)
		code int
		says string
	}{
		"exporters": {func(out *bytes.Buffer) (int, error) {
			return cmdExport([]string{"--data", dir, "--exporter", "hang", "--out", filepath.Join(pids, "out.json"), "acme"}, out)
		}, 1, "export cancelled"},
		"rules": {func(out *bytes.Buffer) (int, error) {
			return cmdLint([]string{"--data", dir, "--all"}, out)
		}, 2, "stopped"},
	} {
		pid := make(chan int, 1)
		go func() {
			defer close(pid)
			for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				b, err := os.ReadFile(filepath.Join(pids, what))
				if err != nil {
					continue
				}
				n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
				pid <- n
				syscall.Kill(os.Getpid(), syscall.SIGINT)
				return
			}
		}()
		var out bytes.Buffer
		code, err := c.run(&out)
		n, ran := <-pid
		if !ran || n == 0 {
			t.Fatalf("%s: the script did not run: %d %v\n%s", what, code, err, out.String())
		}
		if code != c.code || err == nil || err.Error() != c.says {
			t.Errorf("%s: %d %v\n%s", what, code, err, out.String())
		}
		if syscall.Kill(n, 0) == nil {
			syscall.Kill(-n, syscall.SIGKILL)
			t.Errorf("%s: the script still runs", what)
		}
	}
}
