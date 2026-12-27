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
	cmd.Cancel = func() error { return killGroup(cmd) }
}

// endGroup kills what is left of a program's group after the program itself.
// The group keeps its number as long as somebody is in it; an empty one is no
// error that matters.
func endGroup(cmd *exec.Cmd) { killGroup(cmd) }

func killGroup(cmd *exec.Cmd) error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
