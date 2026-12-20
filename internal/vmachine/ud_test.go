package vmachine

import (
	"strings"
	"testing"
)

func TestUserData(t *testing.T) {
	u := UserData(VM{Name: "x", Distro: "ubuntu", User: "a", Password: "p'w", Desktop: true})
	for _, want := range []string{"#cloud-config", "ubuntu-desktop-minimal", "graphical.target", "'p''w'"} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q in\n%s", want, u)
		}
	}
}
