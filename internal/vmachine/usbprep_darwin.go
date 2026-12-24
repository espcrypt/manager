package vmachine

import "context"

// ShareUSB has nothing to do: a Mac lets machines use USB devices.
func ShareUSB(context.Context, []string, []string) error { return nil }
