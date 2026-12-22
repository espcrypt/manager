//go:build !windows && !darwin && !(linux && (amd64 || arm64 || riscv64 || ppc64le || s390x || loong64))

package server

import (
	"context"
	"errors"
)

func attachDisk(ctx context.Context, id, name string, disk *LiveDisk, log func(string, ...any)) (string, func() error, error) {
	return "", nil, errors.New("live vaults are not supported on this system")
}

func dropLiveDir(string) {}
