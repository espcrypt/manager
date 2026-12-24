package app

import (
	"errors"
	goruntime "runtime"
	"strings"

	"espcrypt/internal/front"
	"espcrypt/internal/i18n"
	"espcrypt/internal/quickunlock"
)

type QuickUnlockInfo struct {
	Available bool   `json:"available"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Saved     bool   `json:"saved"`
	// Kept is how many passphrases are on this computer, of any espvault.
	Kept int `json:"kept"`
	// Held: the user locked it, so the app does not ask by itself.
	Held bool `json:"held"`
}

func (a *App) entryFor(deviceID string) *vaultDeviceConnection {
	a.mu.Lock()
	defer a.mu.Unlock()
	if deviceID == "" {
		deviceID = a.activeVaultID
	}
	return a.vaultdevs[deviceID]
}

func (a *App) QuickUnlockStatus(deviceID string) QuickUnlockInfo {
	info := QuickUnlockInfo{Name: quickunlock.Name, Available: quickunlock.Available(), Kept: quickunlock.Count()}
	info.Enabled = info.Available && !a.GetSettings().NoQuickUnlock
	if e := a.entryFor(deviceID); e != nil && info.Enabled {
		info.Saved = quickunlock.Saved(e.Info.Serial)
		info.Held = heldLocked(e.Info.Serial)
	}
	return info
}

// QuickUnlock unlocks a board with the passphrase saved behind Touch ID or
// Windows Hello.
func (a *App) QuickUnlock(deviceID string) error {
	e := a.entryFor(deviceID)
	if e == nil {
		return errors.New("connect your espvault first")
	}
	secret, err := quickunlock.Open(e.Info.Serial, i18n.Text("unlock your espvault"))
	if err != nil {
		return err
	}
	defer wipeBytes(secret)
	pin := string(secret)
	if err := a.unlockDevice(e, pin); err != nil {
		if strings.Contains(err.Error(), "incorrect passphrase") {
			quickunlock.Forget(e.Info.Serial)
			return errors.New("the passphrase of this espvault has changed; type it once")
		}
		return err
	}
	a.rememberPIN(e.Info.Serial, pin)
	a.logf("info", "%s unlocked with %s", e.Info.Label, quickunlock.Name)
	front.Emit("devices:changed", nil)
	front.Emit("device:changed", true)
	return nil
}

// ForgetQuickUnlock erases the passphrase of a board from this computer.
func (a *App) ForgetQuickUnlock(deviceID string) error {
	e := a.entryFor(deviceID)
	if e == nil {
		return errors.New("connect your espvault first")
	}
	a.forgetQuickUnlock(e.Info.Serial)
	return nil
}

// ForgetAllQuickUnlock erases every passphrase kept on this computer, also of
// boards that are not connected.
func (a *App) ForgetAllQuickUnlock() error {
	if err := quickunlock.ForgetAll(); err != nil {
		return err
	}
	a.logf("info", "Erased the passphrases kept on this computer")
	return nil
}

// keepForQuickUnlock saves a passphrase the board just accepted, when the user
// asked for that.
func (a *App) keepForQuickUnlock(e *vaultDeviceConnection, pin string) {
	if a.GetSettings().NoQuickUnlock {
		return
	}
	serial := e.Info.Serial
	go func() {
		if !quickunlock.Available() || (goruntime.GOOS == "windows" && quickunlock.Saved(serial)) {
			return
		}
		fresh := !quickunlock.Saved(serial)
		if err := quickunlock.Save(serial, []byte(pin)); err != nil {
			if !errors.Is(err, quickunlock.ErrCancelled) {
				a.logf("warn", "Could not save the passphrase for %s: %v", quickunlock.Name, err)
				front.Emit("quickunlock:failed", quickunlock.Name+" could not be set up: "+err.Error())
			}
			return
		}
		if fresh {
			a.logf("info", "Passphrase saved for %s", quickunlock.Name)
			front.Emit("quickunlock:saved", "From now on "+quickunlock.Name+" is enough")
		}
	}()
}

func (a *App) forgetQuickUnlock(serial string) { quickunlock.Forget(serial) }
