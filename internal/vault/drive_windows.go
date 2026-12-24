package vault

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// FreeSpace is how many bytes this user can still write in dir.
func FreeSpace(dir string) (int64, bool) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, false
	}
	var free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, nil, nil); err != nil {
		return 0, false
	}
	return int64(free), true
}

// driveRoot: "E:" alone is the folder a program was last in on that drive.
func driveRoot(mount string) string {
	if strings.HasSuffix(mount, ":") {
		return mount + `\`
	}
	return mount
}

// filesystemOf names the file system of a drive the way VeraCrypt does.
func filesystemOf(mount string) (string, error) {
	root, err := windows.UTF16PtrFromString(driveRoot(mount))
	if err != nil {
		return "", err
	}
	name := make([]uint16, 64)
	if err := windows.GetVolumeInformation(root, nil, 0, nil, nil, nil, &name[0], uint32(len(name))); err != nil {
		return "", err
	}
	switch kind := windows.UTF16ToString(name); kind {
	case "NTFS", "exFAT", "ReFS":
		return kind, nil
	case "FAT32", "FAT":
		return "FAT", nil
	default:
		return "", fmt.Errorf("a vault with the file system %q cannot be made larger", kind)
	}
}

func copyTree(ctx context.Context, from, to string) error {
	from, to = driveRoot(from), driveRoot(to)
	args := []string{from, to, "/E", "/COPY:DAT", "/DCOPY:DAT", "/SL", "/SJ", "/R:2", "/W:1", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/XD"}
	for _, name := range []string{"System Volume Information", "$RECYCLE.BIN", "RECYCLER"} {
		args = append(args, filepath.Join(from, name))
	}
	cmd := exec.CommandContext(ctx, "robocopy", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() > 0 && exit.ExitCode() < 8 && ctx.Err() == nil {
		return nil // below 8 says what was copied, not that something failed
	}
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
