package main

// The app's settings (settings.json, next to the vaults). The app reads them
// at start and writes them back from memory, so they only change here while the
// app is not running.

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"espcrypt/internal/quickunlock"
	"espcrypt/internal/vault"
)

type appSetting struct {
	name, key, label string
	def              bool // what the app uses when the key is missing
	invert           bool // the key says what is turned off
}

var appSettings = func() []appSetting {
	list := []appSetting{
		{"stay-unlocked", "stayUnlocked", "Stay unlocked, also after a restart", false, false},
		{"confirm-sign", "confirmSign", "Ask before every SSH signature", false, false},
		{"lock-on-remove", "lockOnRemove", "Close vaults when a board is unplugged or gone", true, false},
		{"lock-on-screen-lock", "lockOnScreenLock", "Lock when the screen is locked", false, false},
		{"lock-on-sleep", "lockOnSleep", "Lock when the computer goes to sleep", false, false},
		{"open-after-unlock", "openAfterUnlock", "Show the folder of an opened vault", true, false},
		{"agent-autostart", "agentAutostart", "Start the SSH agent with the app", false, false},
		{"auto-connect", "autoConnect", "Connect boards by itself", true, false},
		{"notify-on-connect", "notifyOnConnect", "Notify when a board connects", true, false},
		{"background", "runInBackground", "Keep the app in the background", true, false},
		{"start-at-login", "noStartAtLogin", "Start the app at sign-in", false, true},
		{"auto-update", "noAutoUpdate", "Look for app updates by itself", false, true},
		{"auto-backup", "autoBackup", "Save every unlocked board to a file once a day", false, false},
		{"right-click", "noFileMenu", "Show espcrypt in the right-click menu of files", false, true},
		{"browser-extension", "noBrowserExtension", "Work with the browser extension", false, true},
	}
	if quickunlock.Name != "" {
		list = append([]appSetting{{"quick-unlock", "noQuickUnlock", "Unlock with " + quickunlock.Name, false, true}}, list...)
	}
	return list
}()

func (s appSetting) raw(all map[string]json.RawMessage) bool {
	v := s.def
	_ = json.Unmarshal(all[s.key], &v)
	return v
}

func (s appSetting) on(all map[string]json.RawMessage) bool { return s.raw(all) != s.invert }

func (s appSetting) set(on bool) error {
	if err := setAppSetting(s.key, on != s.invert); err != nil {
		return err
	}
	if s.key == "noQuickUnlock" && !on {
		return quickunlock.ForgetAll()
	}
	return nil
}

func onWord(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// appSettingBool reads the value of a key as the app would.
func appSettingBool(key string) bool {
	for _, s := range appSettings {
		if s.key == key {
			return s.raw(loadRawSettings())
		}
	}
	return false
}

func setAppSetting(key string, value any) error {
	all := loadRawSettings()
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	all[key] = b
	out, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(settingsPath()), 0o700); err != nil {
		return err
	}
	return os.WriteFile(settingsPath(), out, 0o600)
}

// mountFolder is where vaults open.
func mountFolder(all map[string]json.RawMessage) string {
	var p string
	if json.Unmarshal(all["mountBase"], &p) == nil && p != "" {
		return p
	}
	return vault.DefaultDir()
}

// lockAfter is after how many minutes without a key or mouse everything locks;
// 0 is never.
func lockAfter(all map[string]json.RawMessage) int {
	n := 0
	_ = json.Unmarshal(all["lockAfterMinutes"], &n)
	return max(0, n)
}

func lockAfterText(n int) string {
	switch n {
	case 0:
		return "never"
	case 1:
		return "1 minute"
	}
	return strconv.Itoa(n) + " minutes"
}

func setLockAfter(s string) error {
	s = strings.ToLower(strings.TrimSpace(s))
	n, err := strconv.Atoi(s)
	if s == "" || s == "off" || s == "never" {
		n, err = 0, nil
	}
	if err != nil || n < 0 || n > 24*60 {
		return errors.New("a number of minutes, or never")
	}
	return setAppSetting("lockAfterMinutes", n)
}

var errAppRunning = errors.New("quit the espcrypt app first: it writes its own settings back")

// appExe is the app's program on Windows; espcrypt.exe is this command.
// oldAppExe is what it was called up to version 0.0.102.
const (
	appExe    = "espcrypt-app.exe"
	oldAppExe = "ESP Crypt.exe"
)

func appRunning() bool {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("pgrep", "-f", "/(espcrypt|ESP Crypt).app/Contents/MacOS/").Run() == nil
	case "windows":
		for _, name := range []string{appExe, oldAppExe} {
			out, _ := exec.Command("tasklist", "/FI", "IMAGENAME eq "+name, "/NH").Output()
			if strings.Contains(strings.ToLower(string(out)), strings.ToLower(name)) {
				return true
			}
		}
		return false
	}
	return exec.Command("pgrep", "-x", "espcrypt-app").Run() == nil
}
