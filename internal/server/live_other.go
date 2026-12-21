//go:build !windows && !linux && !darwin

package server

import (
	"context"
	"errors"
)

func attachDisk(ctx context.Context, id, name string, disk *LiveDisk, log func(string, ...any)) (string, func() error, error) {
	return "", nil, errors.New("live vaults are not supported on this system")
}
