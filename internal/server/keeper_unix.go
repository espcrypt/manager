//go:build !windows

package server

import (
	"os/exec"
	"runtime"
	"syscall"
)

const keeperFirst = KeeperArg

// ownProcess keeps Ctrl-C and the end of espcrypt away from the keeper. On
// Linux it stays in the same session, because sudo remembers a password for
// the terminal.
func ownProcess(cmd *exec.Cmd) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if runtime.GOOS == "linux" {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	return cmd
}
