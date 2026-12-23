//go:build !windows

package vault

import "os"

func linkFolder(target, link string) error { return os.Symlink(target, link) }
