//go:build !windows

package veracrypt

import (
	"os"
	"os/exec"
	"syscall"
)

// hideWindow starts VeraCrypt in a session of its own. On macOS the process
// that serves a FUSE-T mount is a child VeraCrypt leaves running; in the
// terminal's session it would die with the terminal (SIGHUP) or with Ctrl-C,
// and macOS then reports a problem connecting to fuse-t.
func hideWindow(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func listWindows() []MountedVolume { return nil }

func HasDrive(string) bool { return false }

func DriveOf(string, string) string { return "" }

func ownedByMe(st os.FileInfo) bool {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid) == os.Getuid()
	}
	return true
}
