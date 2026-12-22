//go:build !windows

package veracrypt

import (
	"context"
	"path/filepath"
	"strings"
	"syscall"
)

// IsMountPoint tells whether something is mounted on this folder.
func IsMountPoint(dir string) bool {
	var st, parent syscall.Stat_t
	if syscall.Stat(dir, &st) != nil {
		return false
	}
	if syscall.Stat(filepath.Dir(filepath.Clean(dir)), &parent) != nil {
		return false
	}
	return st.Dev != parent.Dev
}

func IsGhost(v MountedVolume) bool {
	target := strings.TrimSpace(v.Target)
	if target == "" || target == "-" {
		return true
	}
	return !IsMountPoint(target)
}

func sameVolume(a, b string) bool {
	if a == b {
		return true
	}
	return realPath(a) == realPath(b)
}

func ReapGhosts(ctx context.Context, info Info, path string) (int, error) {
	mounted, err := List(ctx, info)
	if err != nil {
		return 0, err
	}
	reaped := 0
	var last error
	for _, mv := range mounted {
		if mv.Path == "" || !sameVolume(mv.Path, path) || !IsGhost(mv) {
			continue
		}
		if _, err := Dismount(ctx, info, mv.Path, true); err != nil {
			last = err
			continue
		}
		reaped++
	}
	return reaped, last
}

func MountedAt(ctx context.Context, info Info, path string) (string, bool) {
	mounted, err := List(ctx, info)
	if err != nil {
		return "", false
	}
	for _, mv := range mounted {
		if mv.Path != "" && sameVolume(mv.Path, path) && !IsGhost(mv) {
			return mv.Target, true
		}
	}
	return "", false
}
