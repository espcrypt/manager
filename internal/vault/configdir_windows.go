//go:build windows

package vault

import (
	"os/exec"
	"syscall"
)

// linkFolder makes a junction, which needs no administrator, and hides it.
func linkFolder(target, link string) error {
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:    `cmd.exe /d /c mklink /J "` + link + `" "` + target + `"`,
		HideWindow: true,
	}
	if err := cmd.Run(); err != nil {
		return err
	}
	path, err := syscall.UTF16PtrFromString(link)
	if err != nil {
		return err
	}
	return syscall.SetFileAttributes(path, syscall.FILE_ATTRIBUTE_HIDDEN)
}
