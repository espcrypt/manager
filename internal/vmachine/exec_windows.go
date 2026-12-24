package vmachine

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

func noConsole(cmd *exec.Cmd) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}

// ownGroup: without a console it does not get the Ctrl+C of a terminal.
func ownGroup(cmd *exec.Cmd) *exec.Cmd { return noConsole(cmd) }
