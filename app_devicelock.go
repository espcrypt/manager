package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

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

func (a *App) UnlockVaultDevice(id, pin string) error {
	a.mu.Lock()
	entry := a.vaultdevs[id]
	a.mu.Unlock()
	if entry == nil {
		return errors.New("that espvault is no longer connected")
	}
	if err := a.unlockDevice(entry, pin); err != nil {
		a.logf("error", "Unlock of %s failed: %v", entry.Info.Label, err)
		return err
	}
	a.rememberPIN(entry.Info.Serial, pin)
	a.keepForQuickUnlock(entry, pin)
	a.logf("info", "%s unlocked", entry.Info.Label)
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	runtime.EventsEmit(a.ctx, "device:changed", true)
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
	if _, err := a.vm.LockForDevice(a.ctxOrBg(), entry.Info.serialKey()); err != nil {
		return fmt.Errorf("close the vaults that use %s first (files may be in use): %w", vault.ChipLabel(entry.Info.serialKey()), err)
	}
	holdLocked(entry.Info.Serial)
	a.forgetPIN(entry.Info.Serial)
	if err := entry.Device.Lock(); err != nil {
		return err
	}
	a.logf("info", "%s locked", entry.Info.Label)
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	return nil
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
	if n, err := a.vm.LockForDevice(a.ctxOrBg(), info.serialKey()); err != nil {
		a.logf("error", "Could not lock the vaults that use %s: %v", info.Label, err)
	} else if n > 0 {
		a.logf("info", "Locked %d vault(s) that need %s", n, info.Label)
	}
}
