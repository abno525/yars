//go:build !unix

package program

import "os/exec"

// ownGroup does nothing where there are no process groups: the end of the
// context kills the program itself (exec's default), and a process it started
// can outlive it. WaitDelay still closes its pipes.
func ownGroup(*exec.Cmd) {}

func endGroup(*exec.Cmd) {}
