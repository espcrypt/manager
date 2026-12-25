package app

import (
	"errors"
	"fmt"
	"time"

	"espcrypt/internal/espcrypt"
)

// ResetEspvault erases everything on the espvault id, for its next owner. The
// board does that itself after BOOT is pressed and held for five seconds, so it
// also works with secure boot on and without the passphrase. Returns once the
// board is back and empty.
func (a *App) ResetEspvault(id string) error {
	e := a.vaultEntry(id)
	if e == nil {
		return errors.New("connect this espvault first")
	}
	if isRemotePort(e.Info.Port) {
		return errors.New("a reset only goes over USB: plug the espvault in with a cable")
	}
	st, err := e.Device.Status()
	if err != nil {
		return err
	}
	if !st.FactoryReset {
		return fmt.Errorf("Firmware %s cannot do this yet. Update the firmware first.", st.Version)
	}
	if err := a.lockDevice(e.Info.serialKey()); err != nil {
		return fmt.Errorf("close the vaults that use %s first (files may be in use): %w", e.Info.Label, err)
	}
	a.logf("info", "[ESP32] Resetting %s: press BOOT on the board, then hold it for 5 seconds", e.Info.Label)
	if err := e.Device.FactoryReset(); err != nil {
		return hardenError(err)
	}
	a.logf("info", "[ESP32] %s restarts and erases everything on it", e.Info.Label)
	a.forgetBoard(e.Info)
	return a.waitRestarted(e, 3*time.Minute, func(st espcrypt.DeviceStatus) error {
		if st.Initialized {
			return errors.New("the board came back, but it is not empty; reset it again")
		}
		a.logf("info", "[ESP32] %s is empty and ready for its next owner", e.Info.Label)
		return nil
	})
}

// forgetBoard drops what this computer kept to use the board: the passphrase,
// the Wi-Fi pairing, and the sync, which would fill it again.
func (a *App) forgetBoard(info VaultDeviceInfo) {
	forgetPasswords()
	revokeBridge()
	a.forgetPIN(info.Serial)
	a.forgetQuickUnlock(info.Serial)
	a.forgetPairing(info.Serial)
	mirrorMu.Lock()
	defer mirrorMu.Unlock()
	if c := a.mirrorConfig(); sameBoard(c.Main, info.ID) || sameBoard(c.Backup, info.ID) {
		a.setMirrorConfig(MirrorConfig{})
		a.logf("info", "[Mirror] Stopped: %s was reset", info.Label)
	}
}
