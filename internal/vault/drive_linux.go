package vault

import (
	"errors"

	"golang.org/x/sys/unix"
)

// filesystemOf names the file system of a drive the way VeraCrypt does.
func filesystemOf(mount string) (string, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(mount, &st); err != nil {
		return "", err
	}
	switch uint32(st.Type) {
	case unix.EXT4_SUPER_MAGIC:
		return "Ext4", nil
	case unix.EXFAT_SUPER_MAGIC:
		return "exFAT", nil
	case unix.MSDOS_SUPER_MAGIC:
		return "FAT", nil
	case 0x7366746e, 0x5346544e, unix.FUSE_SUPER_MAGIC: // ntfs3, ntfs, ntfs-3g
		return "NTFS", nil
	}
	return "", errors.New("a vault with this file system cannot be made larger")
}
