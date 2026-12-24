package app

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"espcrypt/internal/front"
	"espcrypt/internal/vault"
)

func (a *App) allKeyStores() []vault.KeyStore {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]vault.KeyStore, 0, len(a.vaultdevs))
	for _, entry := range a.vaultdevs {
		out = append(out, entry.Device)
	}
	return out
}

func (a *App) UnlockVaultDevice(id, pin string, keep bool) error {
	a.mu.Lock()
	entry := a.vaultdevs[id]
	a.mu.Unlock()
	if entry == nil {
		return errors.New("that espvault is no longer connected")
	}
	started := time.Now()
	if err := a.unlockDevice(entry, pin); err != nil {
		a.logf("error", "Unlock of %s failed: %v", entry.Info.Label, err)
		return err
	}
	a.rememberPIN(entry.Info.Serial, pin)
	if keep {
		a.keepForQuickUnlock(entry, pin)
	}
	took, how := time.Since(started).Seconds(), ""
	if st, err := entry.Device.Status(); err == nil && st.KDF != "" {
		how = " with its " + st.KDF
	}
	a.logf("info", "%s unlocked in %.1f s%s", entry.Info.Label, took, how)
	front.Emit("devices:changed", nil)
	front.Emit("device:changed", true)
	return nil
}

func (a *App) LockVaultDevice(id string) error {
	a.mu.Lock()
	entry := a.vaultdevs[id]
	active := id == a.activeVaultID
	a.mu.Unlock()
	if entry == nil {
		return nil
	}
	if active {
		return a.Logout()
	}
	if err := a.lockDevice(entry.Info.serialKey()); err != nil {
		return fmt.Errorf("close the vaults that use %s first (files may be in use): %w", vault.ChipLabel(entry.Info.serialKey()), err)
	}
	holdLocked(entry.Info.Serial)
	forgetPasswords()
	revokeBridge()
	a.forgetPIN(entry.Info.Serial)
	if err := entry.Device.Lock(); err != nil {
		return err
	}
	a.logf("info", "%s locked", entry.Info.Label)
	front.Emit("devices:changed", nil)
	return nil
}

func (a *App) lockOwnVaults(entry *vaultDeviceConnection) error {
	a.mu.Lock()
	alone := len(a.vaultdevs) <= 1
	a.mu.Unlock()
	key := entry.Info.serialKey()
	if alone || key == "" {
		return a.LockAllVaults()
	}
	if _, err := a.vm.LockForLost(a.ctxOrBg(), key); err != nil {
		return err
	}
	a.closeServers(key, true)
	return nil
}

func (a *App) ownsSerial(serial string) bool {
	entry, err := a.activeVault()
	if err != nil || serial == "" {
		return true
	}
	key := entry.Info.serialKey()
	return key == "" || strings.EqualFold(vault.ChipLabel(serial), vault.ChipLabel(key)) || a.mirrorPartners(serial, key)
}

func (a *App) lockVaultsOnRemoval(info VaultDeviceInfo) {
	if !a.GetSettings().LockOnRemove {
		return
	}
	if p := a.unlockedMirrorPartner(info); p != "" {
		a.logf("info", "%s is gone; vaults stay open because %s holds the same keys", info.Label, p)
		return
	}
	a.lockVaultsForDevice(info)
}

func (a *App) unlockedMirrorPartner(info VaultDeviceInfo) string {
	a.mu.Lock()
	entries := make([]*vaultDeviceConnection, 0, len(a.vaultdevs))
	for _, e := range a.vaultdevs {
		entries = append(entries, e)
	}
	a.mu.Unlock()
	for _, e := range entries {
		if isRemotePort(e.Info.Port) || e.Info.ID == info.ID || !a.mirrorPartners(e.Info.ID, info.ID) {
			continue
		}
		if st, err := e.Device.CachedStatus(2 * time.Second); err == nil && st.Unlocked {
			return e.Info.Label
		}
	}
	return ""
}

func (a *App) lockVaultsForDevice(info VaultDeviceInfo) {
	n, err := a.vm.LockForLost(a.ctxOrBg(), info.serialKey())
	if err == nil {
		a.closeServers(info.serialKey(), true)
		if n > 0 {
			a.logf("info", "Locked %d vault(s) that need %s", n, info.Label)
			front.Emit("vaults:changed", nil)
		}
		return
	}
	a.logf("error", "Could not lock the vaults that use %s: %v", info.Label, err)
	a.notifyForce("A vault is still open", info.Label+" is gone, but a program still uses its vault. It closes as soon as that program lets go.", "vaults")
	go a.lockWhenFree(info)
}

// lockWhenFree keeps trying to close the vaults of a board that is gone while
// a program still has files of them open, until it works or the board is back.
// Never by force: that loses what the program has not saved.
func (a *App) lockWhenFree(info VaultDeviceInfo) {
	for {
		select {
		case <-a.ctxOrBg().Done():
			return
		case <-time.After(5 * time.Second):
		}
		if !a.GetSettings().LockOnRemove || a.entryByDeviceID(info.Serial) != nil {
			return
		}
		if n, err := a.vm.LockForLost(a.ctxOrBg(), info.serialKey()); err == nil {
			a.closeServers(info.serialKey(), true)
			if n > 0 {
				a.logf("info", "Locked %d vault(s) that need %s, now that nothing uses them", n, info.Label)
				front.Emit("vaults:changed", nil)
			}
			return
		}
	}
}
