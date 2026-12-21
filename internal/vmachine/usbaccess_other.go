//go:build !linux

package vmachine

func usbWritable(string) bool { return true }
