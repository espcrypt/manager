//go:build darwin

package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestAutostartPlist(t *testing.T) {
	plist := autostartPlist("/Applications/A & B.app/Contents/MacOS/espcrypt-app")
	cmd := exec.Command("plutil", "-lint", "-")
	cmd.Stdin = strings.NewReader(string(plist))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("plist is not valid: %v %s", err, out)
	}
}
