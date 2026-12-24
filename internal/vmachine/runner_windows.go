package vmachine

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func detached(cmd *exec.Cmd) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP}
	return cmd
}

func giveSecrets(cmd *exec.Cmd, secrets []string) (func(), error) {
	var names []string
	done := func() {
		for _, n := range names {
			if st, err := os.Stat(n); err == nil {
				_ = os.WriteFile(n, make([]byte, st.Size()), 0o600)
			}
			_ = os.Remove(n)
		}
		names = nil
	}
	for i := 1; i < len(secrets); i += 2 {
		f, err := os.CreateTemp("", "ec")
		if err != nil {
			done()
			return nil, err
		}
		names = append(names, f.Name())
		_, err = f.WriteString(secrets[i])
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			done()
			return nil, err
		}
		cmd.Env = append(cmd.Environ(), fmt.Sprintf("ESPCRYPT_S%d=%s", i/2, f.Name()))
	}
	return done, nil
}

func secretArgs(cmd *exec.Cmd, secrets []string) []string {
	var out []string
	for i := 0; i < len(secrets); i += 2 {
		prefix := fmt.Sprintf("ESPCRYPT_S%d=", i/2)
		for _, e := range cmd.Env {
			if name, ok := strings.CutPrefix(e, prefix); ok {
				out = append(out, "-object", fmt.Sprintf("secret,id=%s,file=%s", secrets[i], inOption(name)))
			}
		}
	}
	return out
}

func image(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil || code != 259 {
		return ""
	}
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return "?"
	}
	return windows.UTF16ToString(buf[:n])
}

func alive(pid int) bool { return pid > 1 && image(pid) != "" }

func isQemu(pid int) bool {
	return pid > 1 && strings.Contains(strings.ToLower(image(pid)), "qemu-system-")
}

func killPID(pid int) {
	if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid)); err == nil {
		_ = windows.TerminateProcess(h, 1)
		_ = windows.CloseHandle(h)
	}
}

// began tells a process apart from another one that gets its number later.
func began(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var start, end, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &start, &end, &kernel, &user) != nil {
		return ""
	}
	return fmt.Sprint(start.Nanoseconds())
}
