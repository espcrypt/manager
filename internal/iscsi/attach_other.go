//go:build !windows

package iscsi

import (
	"context"
	"errors"
)

// Mounted is Windows only.
func Mounted(device, letter string) {}

// Attach is Windows only; Linux and macOS attach live vaults another way.
func Attach(ctx context.Context, t *Target) (string, func() error, error) {
	return "", nil, errors.New("live vaults through iSCSI are for Windows")
}
