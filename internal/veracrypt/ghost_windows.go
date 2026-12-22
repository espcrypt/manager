//go:build windows

package veracrypt

import "context"

func IsGhost(v MountedVolume) bool { return false }

func ReapGhosts(ctx context.Context, info Info, path string) (int, error) { return 0, nil }

func MountedAt(ctx context.Context, info Info, path string) (string, bool) { return "", false }

func IsMountPoint(string) bool { return false }
