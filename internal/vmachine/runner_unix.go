//go:build !windows

package vmachine

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func detached(cmd *exec.Cmd) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

func giveSecrets(cmd *exec.Cmd, secrets []string) (func(), error) {
	var open []*os.File
	done := func() {
		for _, f := range open {
			_ = f.Close()
		}
		open = nil
	}
	for i := 1; i < len(secrets); i += 2 {
		r, w, err := os.Pipe()
		if err != nil {
			done()
			return nil, err
		}
		open = append(open, r)
		_, err = w.WriteString(secrets[i])
		_ = w.Close()
		if err != nil {
			done()
			return nil, err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	}
	return done, nil
}

func secretArgs(_ *exec.Cmd, secrets []string) []string {
	var out []string
	for i := 0; i < len(secrets); i += 2 {
		out = append(out, "-object", fmt.Sprintf("secret,id=%s,file=/dev/fd/%d", secrets[i], 3+i/2))
	}
	return out
}

func alive(pid int) bool { return pid > 1 && syscall.Kill(pid, 0) == nil }

func isQemu(pid int) bool {
	if !alive(pid) {
		return false
	}
	out, err := exec.Command("ps", "-o", "command=", "-p", fmt.Sprint(pid)).Output()
	return err == nil && strings.Contains(string(out), "qemu-system-")
}

func killPID(pid int) { _ = syscall.Kill(pid, syscall.SIGKILL) }

// began tells a process apart from another one that gets its number later.
func began(pid int) string {
	cmd := exec.Command("ps", "-o", "lstart=", "-p", fmt.Sprint(pid))
	cmd.Env = append(os.Environ(), "LC_ALL=C", "TZ=UTC")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.Join(strings.Fields(string(out)), " ")
}
