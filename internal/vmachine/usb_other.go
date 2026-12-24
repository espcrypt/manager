//go:build !windows

package vmachine

// USBArg is only for Windows.
const USBArg = "--espcrypt-usb"

func RunUSB([]string) int { return 1 }

func listUSBWindows() []USBDevice { return nil }
