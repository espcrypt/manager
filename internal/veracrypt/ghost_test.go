//go:build !windows

package veracrypt

import "testing"

func TestIsGhost(t *testing.T) {
	cases := map[string]bool{"": true, "-": true, "  ": true, t.TempDir(): true, "/dev": false}
	for target, want := range cases {
		if got := IsGhost(MountedVolume{Target: target}); got != want {
			t.Errorf("IsGhost(%q) = %v, want %v", target, got, want)
		}
	}
}
