package main

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/espcrypt"
)

func (a *App) ConnectVaultDevice(port string) error {
	a.deviceSwitchMu.Lock()
	defer a.deviceSwitchMu.Unlock()
	if strings.TrimSpace(port) == "" {
		return errors.New("choose a serial port")
	}
	a.mu.Lock()
	delete(a.userDisconnected, strings.ToUpper(port))
	a.mu.Unlock()
	if _, registered := a.vaultDeviceForPort(port); registered {
		return nil
	}
	dev := &espcrypt.Device{Port: port}
	status, err := dev.Status()
	if err != nil {
		dev.Close()
		a.logf("error", "Custom Vault connection failed: %v", err)
		return err
	}
	if !espcrypt.SupportedChip(status.Chip) {
		dev.Close()
		return errors.New("the connected board does not run espcrypt firmware")
	}
	return a.registerVaultDevice(dev, status)
}

func (a *App) registerVaultDevice(dev *espcrypt.Device, status espcrypt.DeviceStatus) error {
	port := dev.Port
	id := vaultDeviceID(status, port)
	label := status.Chip
	serial := status.DeviceID
	if serial == "" {
		serial = status.Serial
	}
	if serial != "" {
		label += " · " + serial
	} else {
		label += " · " + port
	}
	a.mu.Lock()
	if a.vaultdevs == nil {
		a.vaultdevs = make(map[string]*vaultDeviceConnection)
	}
	// The same board must not be listed twice over the air (say, once under
	// an older ID): the newest connection replaces any other remote entry
	// with the same serial or port.
	if isRemotePort(port) {
		for otherID, other := range a.vaultdevs {
			if otherID == id || !isRemotePort(other.Info.Port) {
				continue
			}
			if strings.EqualFold(other.Info.Port, port) || (serial != "" && strings.EqualFold(other.Info.Serial, serial)) {
				delete(a.vaultdevs, otherID)
				if a.activeVaultID == otherID {
					a.activeVaultID = ""
				}
				go other.Device.Retire()
			}
		}
	}
	if existing := a.vaultdevs[id]; existing != nil {

		if isRemotePort(existing.Info.Port) && !isRemotePort(port) {
			delete(a.vaultdevs, id)
			a.mu.Unlock()
			existing.Device.Retire()
			a.logf("info", "%s is on USB again; using USB instead of %s", label, transportOf(existing.Info.Port))
			a.mu.Lock()
		} else {
			a.mu.Unlock()
			dev.Close()
			if existing.Info.Port != port {
				return fmt.Errorf("this espvault is already registered on %s", existing.Info.Port)
			}
			return nil
		}
	}
	firmware := status.Firmware
	if firmware == "" {
		if status.Passkey {
			firmware = FirmwareVaultKey
		} else {
			firmware = FirmwareVault
		}
	}
	entry := &vaultDeviceConnection{Info: VaultDeviceInfo{ID: id, Label: label, Port: port, Chip: status.Chip, Firmware: firmware, Serial: serial,
		Transport: transportOf(port)}, Device: dev}
	a.vaultdevs[id] = entry

	selected := false

	// A board over Wi-Fi becomes the active one too when no other
	// is: otherwise the app showed "Not connected" while the only espvault was
	// connected (and unlocked) over Wi-Fi. Plugged in by USB later, the
	// same board takes over this entry (above).
	if a.activeVaultID == "" {
		a.activeVaultID = id
		if a.settings.ActiveVaultID == "" || a.settings.ActiveVaultID == id {
			a.settings.ActiveVaultID = id
		}
		selected = true
	}
	a.mu.Unlock()
	if selected {
		_ = a.persistSettings()
	}
	a.rememberBoard(port, serial)
	a.logf("info", "Registered %s on %s", label, port)
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	runtime.EventsEmit(a.ctx, "device:changed", selected)
	return nil
}

func vaultDeviceID(status espcrypt.DeviceStatus, port string) string {
	chip := strings.ToUpper(strings.TrimSpace(status.Chip))
	serial := strings.ToUpper(strings.TrimSpace(status.DeviceID))
	if serial == "" {
		serial = strings.ToUpper(strings.TrimSpace(status.Serial))
	}
	if serial == "" {
		return "port:" + strings.ToUpper(strings.TrimSpace(port))
	}
	return chip + ":" + serial
}

func (a *App) ListVaultDevices() []VaultDeviceInfo {
	a.mu.Lock()
	devices := make([]VaultDeviceInfo, 0, len(a.vaultdevs))
	entries := make([]*vaultDeviceConnection, 0, len(a.vaultdevs))
	for id, entry := range a.vaultdevs {
		info := entry.Info
		info.Active = id == a.activeVaultID
		info.Key = info.serialKey()
		switch {
		case sameBoard(id, a.settings.Mirror.Main):
			info.MirrorRole = "main"
		case sameBoard(id, a.settings.Mirror.Backup):
			info.MirrorRole = "backup"
		}
		devices = append(devices, info)
		entries = append(entries, entry)
	}
	a.mu.Unlock()
	for i, entry := range entries {
		if st, err := entry.Device.CachedStatus(5 * time.Second); err == nil {
			devices[i].Unlocked = st.Unlocked
		}
	}
	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Active != devices[j].Active {
			return devices[i].Active
		}
		return devices[i].Label < devices[j].Label
	})
	return devices
}

func (a *App) SetActiveVaultDevice(id string) error {
	a.deviceSwitchMu.Lock()
	defer a.deviceSwitchMu.Unlock()
	a.mu.Lock()
	oldID := a.activeVaultID
	var target *vaultDeviceConnection
	if id != "" {
		target = a.vaultdevs[id]
		if target == nil {
			a.mu.Unlock()
			return errors.New("select a registered espvault")
		}
	}
	a.mu.Unlock()
	if oldID == id {
		return nil
	}
	if target != nil {
		status, err := target.Device.CachedStatus(5 * time.Second)
		if err != nil {
			return fmt.Errorf("selected espvault is not responding: %w", err)
		}
		if !espcrypt.SupportedChip(status.Chip) {
			return errors.New("selected port is no longer running espcrypt firmware")
		}
	}

	a.mu.Lock()
	if a.activeVaultID != oldID || (id != "" && a.vaultdevs[id] != target) {
		a.mu.Unlock()
		return errors.New("the selected espvault changed; retry the switch")
	}
	a.activeVaultID = id
	a.settings.ActiveVaultID = id
	a.mu.Unlock()
	if err := a.persistSettings(); err != nil {
		a.logf("error", "Could not save the active espvault: %v", err)
	}
	if target == nil {
		a.logf("info", "No active espvault selected")
	} else {
		a.logf("info", "Active espvault is now %s on %s", target.Info.Label, target.Info.Port)
	}
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	runtime.EventsEmit(a.ctx, "device:changed", target != nil)
	return nil
}

func (a *App) DisconnectVaultDevice(id string) error {
	a.mu.Lock()
	entry := a.vaultdevs[id]
	a.mu.Unlock()
	if err := a.disconnectVaultDevice(id); err != nil {
		return err
	}
	if entry != nil {
		a.mu.Lock()
		a.userDisconnected[strings.ToUpper(entry.Info.Port)] = true
		a.mu.Unlock()
	}
	return nil
}

func (a *App) disconnectVaultDevice(id string) error {
	a.deviceSwitchMu.Lock()
	defer a.deviceSwitchMu.Unlock()
	a.mu.Lock()
	entry := a.vaultdevs[id]
	active := id == a.activeVaultID
	a.mu.Unlock()
	if entry == nil {
		return nil
	}
	if active {
		if err := a.LockAllVaults(); err != nil {
			return fmt.Errorf("close mounted vaults before disconnecting: %w", err)
		}
	} else if _, err := a.vm.LockForDevice(a.ctxOrBg(), entry.Info.serialKey()); err != nil {
		return fmt.Errorf("close the vaults that use %s before disconnecting: %w", entry.Info.Label, err)
	}
	if err := entry.Device.Lock(); err != nil {
		return fmt.Errorf("could not lock espvault: %w", err)
	}
	a.mu.Lock()
	if a.vaultdevs[id] == entry {
		delete(a.vaultdevs, id)
		if a.activeVaultID == id {
			a.activeVaultID = ""
		}
	}
	a.mu.Unlock()
	entry.Device.Retire()
	a.logf("info", "Disconnected %s", entry.Info.Label)
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	runtime.EventsEmit(a.ctx, "device:changed", false)
	return nil
}

func (a *App) vaultDeviceForPort(port string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, entry := range a.vaultdevs {
		if strings.EqualFold(entry.Info.Port, port) {
			return id, true
		}
	}
	return "", false
}

func (a *App) InitializeVaultStorage() error {
	a.mu.Lock()
	entry := a.vaultdevs[a.activeVaultID]
	a.mu.Unlock()
	if entry == nil {
		return errors.New("select a connected espvault first")
	}
	if err := entry.Device.InitializeStorage(); err != nil {
		return err
	}
	a.logf("info", "espvault storage is ready")
	runtime.EventsEmit(a.ctx, "device:changed", true)
	return nil
}

func (a *App) SetupVaultPIN(pin string) error {
	if len(pin) < 4 || len(pin) > 64 {
		return errors.New("Vault PIN or passphrase must be 4 to 64 bytes")
	}
	a.mu.Lock()
	entry := a.vaultdevs[a.activeVaultID]
	a.mu.Unlock()
	if entry == nil {
		return errors.New("select a connected espvault first")
	}
	status, err := entry.Device.Status()
	if err != nil {
		return err
	}
	if !status.StorageReady {
		return errors.New("initialize Vault storage first")
	}
	if err := entry.Device.SetupPIN(pin); err != nil {
		a.logf("error", "Vault passphrase setup failed: %v", err)
		return err
	}
	a.logf("warn", "Custom Vault passphrase set; keyfile storage is initialized")
	runtime.EventsEmit(a.ctx, "device:changed", true)
	return nil
}

func (a *App) optionsDevice() (*vaultDeviceConnection, error) {
	a.mu.Lock()
	entry := a.vaultdevs[a.activeVaultID]
	a.mu.Unlock()
	if entry == nil {
		return nil, errors.New("select a connected espvault first")
	}
	st, err := entry.Device.Status()
	if err != nil {
		return nil, err
	}
	if !st.BoardOptions {
		return nil, fmt.Errorf("firmware %s cannot do this yet; update the firmware first", st.Version)
	}
	if isRemotePort(entry.Info.Port) {
		return nil, errors.New("connect the espvault with USB for this")
	}
	return entry, nil
}

// TurnOffPassphrase: the board is used without a passphrase from now on.
// pin is the current passphrase (empty on a board that has none yet). The
// board asks for BOOT pressed and then held.
func (a *App) TurnOffPassphrase(pin string) error {
	entry, err := a.optionsDevice()
	if err != nil {
		return err
	}
	a.logf("info", "Turning the passphrase of %s off: press BOOT, then hold BOOT for 2 seconds", entry.Info.Label)
	if err := entry.Device.SetPassphrase(false, pin, ""); err != nil {
		return err
	}
	a.forgetQuickUnlock(entry.Info.Serial)
	a.logf("warn", "%s now works without a passphrase", entry.Info.Label)
	runtime.EventsEmit(a.ctx, "device:changed", true)
	return nil
}

// TurnOnPassphrase protects the board with a passphrase again.
func (a *App) TurnOnPassphrase(newPIN string) error {
	if len(newPIN) < 4 || len(newPIN) > 64 {
		return errors.New("Vault PIN or passphrase must be 4 to 64 bytes")
	}
	entry, err := a.optionsDevice()
	if err != nil {
		return err
	}
	a.logf("info", "Setting a passphrase on %s: press BOOT, then hold BOOT for 2 seconds", entry.Info.Label)
	if err := entry.Device.SetPassphrase(true, "", newPIN); err != nil {
		return err
	}
	a.logf("info", "%s has a passphrase again", entry.Info.Label)
	runtime.EventsEmit(a.ctx, "device:changed", true)
	return nil
}

// SetBoardConfirm turns the BOOT confirmation of dangerous steps on or off.
func (a *App) SetBoardConfirm(on bool) error {
	entry, err := a.optionsDevice()
	if err != nil {
		return err
	}
	if !on {
		a.logf("info", "Turning the BOOT confirmation of %s off: press BOOT, then hold BOOT for 2 seconds", entry.Info.Label)
	}
	if err := entry.Device.SetBoardConfirm(on); err != nil {
		return err
	}
	if on {
		a.logf("info", "%s asks for BOOT again before dangerous steps", entry.Info.Label)
	} else {
		a.logf("warn", "%s no longer asks for BOOT before dangerous steps", entry.Info.Label)
	}
	runtime.EventsEmit(a.ctx, "device:changed", true)
	return nil
}
