package app

import (
	"strings"
	"testing"
)

func TestUpdateResult(t *testing.T) {
	for _, c := range []struct{ left, current, level, part string }{
		{"exit 0 0.0.110\r\n", "0.0.110", "info", "0.0.110 was installed"},
		{"exit 0", "0.0.110", "info", "0.0.110 was installed"},
		// The installer was content, but the old app is still there.
		{"exit 0 0.0.110", "0.0.108", "error", "0.0.110 was not put in place"},
		{"exit 2 0.0.110", "0.0.108", "error", "exit 2"},
		{"error no such file", "0.0.108", "error", "did not run: no such file"},
		{"", "0.0.108", "error", "failed"},
	} {
		level, text := updateResult(c.left, c.current)
		if level != c.level || !strings.Contains(text, c.part) {
			t.Errorf("%q: %s %q", c.left, level, text)
		}
	}
}
