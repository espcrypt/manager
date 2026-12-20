package vmachine

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	armName = regexp.MustCompile(`(?i)(arm64|aarch64|_arm_|-arm-)`)
	x86Name = regexp.MustCompile(`(?i)(x64|amd64|x86[_-]64|x86_64|64bit|64-bit)`)
)

func ISOArch(path string) string {
	name := strings.ToLower(filepath.Base(path))
	switch {
	case armName.MatchString(name):
		return "aarch64"
	case x86Name.MatchString(name):
		return "x86_64"
	}
	return ""
}

func archLabel(a string) string {
	if a == "aarch64" {
		return "ARM (aarch64)"
	}
	return "Intel/AMD (x64)"
}
