package vmachine

import (
	"strings"
	"testing"
)

func TestUserData(t *testing.T) {
	u := UserData(VM{Name: "x", Distro: "ubuntu", User: "a", Password: "p'w", Desktop: true}, 1234)
	for _, want := range []string{"#cloud-config", "ubuntu-desktop-minimal", "graphical.target", "'p''w'", "phone_home", "10.0.2.2:1234/done"} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q in\n%s", want, u)
		}
	}
}
