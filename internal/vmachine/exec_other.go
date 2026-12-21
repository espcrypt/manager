//go:build !windows

package vmachine

import "os/exec"

func noConsole(cmd *exec.Cmd) *exec.Cmd { return cmd }
