//go:build !windows

package gitsign

import "os/exec"

func run(name string, args ...string) *exec.Cmd { return exec.Command(name, args...) }
