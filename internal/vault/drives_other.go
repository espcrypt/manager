//go:build !windows

package vault

func usedDriveLetters() map[byte]bool { return nil }
