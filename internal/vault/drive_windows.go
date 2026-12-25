package vault

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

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

// written is how much of a file that is being made has been written. VeraCrypt
// gives the file its full size at once and Windows then fills it with zeros, so
// the size says nothing; this asks up to where there is data.
func written(path string) (int64, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	const queryFileRegions, validCached = 0x90284, 1
	type region struct {
		offset, length  int64
		usage, reserved uint32
	}
	in := region{length: 1 << 62, usage: validCached}
	var out struct {
		flags, total, count, reserved uint32
		first                         region
	}
	var n uint32
	err = windows.DeviceIoControl(h, queryFileRegions, (*byte)(unsafe.Pointer(&in)), uint32(unsafe.Sizeof(in)),
		(*byte)(unsafe.Pointer(&out)), uint32(unsafe.Sizeof(out)), &n, nil)
	if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		// Not every file system can tell.
		return 0, err
	}
	if out.count == 0 || out.first.offset != 0 || out.first.usage&validCached == 0 {
		return 0, nil
	}
	return out.first.length, nil
}

// canSparse tells whether files in dir can leave out what is empty.
func canSparse(dir string) bool {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false
	}
	root := make([]uint16, windows.MAX_PATH)
	if err := windows.GetVolumePathName(p, &root[0], uint32(len(root))); err != nil {
		return false
	}
	var flags uint32
	const supportsSparse = 0x40
	return windows.GetVolumeInformation(&root[0], nil, 0, nil, nil, &flags, nil, 0) == nil && flags&supportsSparse != 0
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
