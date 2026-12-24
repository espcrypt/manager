//go:build !windows && !darwin

package i18n

import (
	"os"
	"strings"
)

func system() []string {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(name); v != "" {
			// The list of LANGUAGE counts, except when the C language is asked.
			if v != "C" && v != "POSIX" {
				return append(strings.Split(os.Getenv("LANGUAGE"), ":"), v)
			}
			return nil
		}
	}
	return nil
}
