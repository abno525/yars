//go:build unix

package program

import (
	"os/exec"
	"syscall"
)

// ownGroup gives a program its own process group and makes the end of its
// context kill the whole group: what the program started goes with it.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
