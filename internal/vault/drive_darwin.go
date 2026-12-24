package vault

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// filesystemOf names the file system of a drive the way VeraCrypt does.
func filesystemOf(mount string) (string, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(mount, &st); err != nil {
		return "", err
	}
	switch kind := unix.ByteSliceToString(st.Fstypename[:]); kind {
	case "exfat":
		return "exFAT", nil
	case "apfs":
		return "APFS", nil
	case "hfs":
		return "MacOsExt", nil
	case "msdos":
		return "FAT", nil
	default:
		return "", fmt.Errorf("a vault with the file system %q cannot be made larger", kind)
	}
}
