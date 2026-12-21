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
