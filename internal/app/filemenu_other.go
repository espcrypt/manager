//go:build !windows

package app

// On macOS the program itself says what it adds to the menu of the Finder
// (Info.plist). On Linux the espcrypt command does it.
func setFileMenu(bool) error { return nil }
