package vault

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	configOnce sync.Once
	configDir  string
)

// ConfigDir is the folder with the settings and everything else the app keeps.
func ConfigDir() string {
	configOnce.Do(func() {
		base, _ := os.UserConfigDir()
		configDir = settle(base)
	})
	return configDir
}

// movedMark tells that the folder was moved to its present name, so that a
// folder an old version makes afterwards is not taken for the real one.
const movedMark = ".moved"

// settle moves the folder of before the app was called espcrypt to its name of
// now. The old name stays as a link: browsers load the extension from there,
// and an espcrypt command that is not updated yet keeps using the same data.
func settle(base string) string {
	dir := filepath.Join(base, "espcrypt")
	real := func(path string) bool {
		info, err := os.Lstat(path)
		return err == nil && info.IsDir()
	}
	if _, err := os.Stat(filepath.Join(dir, movedMark)); err == nil {
		return dir
	}
	for _, name := range []string{"ESP Crypt", "ESP Vault Manager"} {
		old := filepath.Join(base, name)
		if !real(old) {
			continue
		}
		aside := ""
		if real(dir) {
			// Left by a very early version; the old folder is the one in use.
			aside = dir + "-before-" + time.Now().Format("20060102-150405")
			if os.Rename(dir, aside) != nil {
				return old
			}
		}
		if os.Rename(old, dir) != nil {
			if aside != "" {
				_ = os.Rename(aside, dir)
			}
			if real(old) {
				return old // in use now; the next start moves it
			}
			return dir // another espcrypt was first
		}
		_ = os.WriteFile(filepath.Join(dir, movedMark), nil, 0o600)
		_ = linkFolder(dir, old)
		return dir
	}
	return dir
}
