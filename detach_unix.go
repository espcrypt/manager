//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

func installedBrowser() string { return "" }

func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
