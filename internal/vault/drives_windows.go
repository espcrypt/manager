//go:build windows

package vault

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// usedDriveLetters returns the letters Windows has assigned (disks, USB
// sticks, network drives, also when offline) plus remembered network drive
// mappings that are not connected yet.
func usedDriveLetters() map[byte]bool {
	used := map[byte]bool{}
	if mask, err := windows.GetLogicalDrives(); err == nil {
		for i := 0; i < 26; i++ {
			if mask&(1<<i) != 0 {
				used['A'+byte(i)] = true
			}
		}
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Network`, registry.ENUMERATE_SUB_KEYS); err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			if len(n) == 1 {
				c := n[0] &^ 0x20 // upper case
				if c >= 'A' && c <= 'Z' {
					used[c] = true
				}
			}
		}
	}
	return used
}
