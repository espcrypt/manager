//go:build !windows

package app

import (
	"os/exec"
	"syscall"
)

func installedBrowser(...string) string { return "" }

// outlive lets a program stay when the browser ends the one that started it.
func outlive(cmd *exec.Cmd) { detach(cmd) }

func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
