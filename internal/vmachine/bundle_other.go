//go:build !darwin

package vmachine

func WindowArgs(binary string, args []string) []string { return args }

func WindowBinary(binary string, vm VM) string { return binary }
