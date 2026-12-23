package server

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

const keeperFirst = keeperStart

func ownProcess(cmd *exec.Cmd) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP}
	return cmd
}
