//go:build linux

package vmachine

import "golang.org/x/sys/unix"

func usbWritable(path string) bool { return unix.Access(path, unix.W_OK) == nil }
