package i18n

import (
	"os/exec"
	"strings"
)

func system() []string {
	// ( "nl-NL", "en-NL" ), a language on each line.
	out, _ := exec.Command("/usr/bin/defaults", "read", "-g", "AppleLanguages").Output()
	return strings.FieldsFunc(string(out), func(r rune) bool { return strings.ContainsRune("()\", \n", r) })
}
