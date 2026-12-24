//go:build !windows

package vmachine

import (
	"os/exec"
	"syscall"
)

func noConsole(cmd *exec.Cmd) *exec.Cmd { return cmd }

// ownGroup keeps Ctrl+C in a terminal away from the machine: that would cut its
// power, while espcrypt shuts it down.
func ownGroup(cmd *exec.Cmd) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}
