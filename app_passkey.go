package main

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"espcrypt/internal/esp"
	"espcrypt/internal/passkey"
)

type PasskeyDeviceInfo struct {
	Port   string         `json:"port"`
	Status passkey.Status `json:"status"`
	Error  string         `json:"error,omitempty"`
}

func (a *App) ListPasskeyDevices() []PasskeyDeviceInfo {
	out := []PasskeyDeviceInfo{}
	if a.romBusy.Load() != 0 {
		return out
	}
	ports, err := esp.ListPorts()
	if err != nil {
		return out
	}
	for _, p := range ports {
		if !p.Passkey {
			continue
		}
		info := PasskeyDeviceInfo{Port: p.Name}
		st, err := a.passkeyOn(p.Name).Status()
		if err != nil {
			info.Error = err.Error()
		}
		info.Status = st
		out = append(out, info)
	}
	// An espvault with passkeys reached over Wi-Fi: its passkeys
	// are managed through the same encrypted link as everything else.
	a.mu.Lock()
	var remote []*vaultDeviceConnection
	for _, e := range a.vaultdevs {
		if isRemotePort(e.Info.Port) {
			remote = append(remote, e)
		}
	}
	a.mu.Unlock()
	for _, e := range remote {
		if st, err := e.Device.CachedStatus(15 * time.Second); err != nil || !st.Passkey {
			continue
		}
		info := PasskeyDeviceInfo{Port: e.Info.Port}
		st, err := a.passkeyOn(e.Info.Port).Status()
		if err != nil {
			info.Error = err.Error()
		}
		info.Status = st
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func (a *App) passkeyOn(port string) *passkey.Device {
	if id, ok := a.vaultDeviceForPort(port); ok {
		a.mu.Lock()
		entry := a.vaultdevs[id]
		a.mu.Unlock()
		if entry != nil {
			return &passkey.Device{Port: port, Via: entry.Device.Command}
		}
	}
	return &passkey.Device{Port: port}
}

func (a *App) passkeyDevice(port string) (*passkey.Device, error) {
	if strings.TrimSpace(port) == "" {
		return nil, errors.New("choose a security key")
	}
	return a.passkeyOn(port), nil
}

func (a *App) ListPasskeys(port string) ([]passkey.Credential, error) {
	d, err := a.passkeyDevice(port)
	if err != nil {
		return nil, err
	}
	return d.List()
}

func (a *App) RenamePasskey(port, id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return errors.New("give the passkey a name (at most 64 characters)")
	}
	d, err := a.passkeyDevice(port)
	if err != nil {
		return err
	}
	if err := d.Rename(id, name); err != nil {
		return err
	}
	a.logf("info", "[Passkey] Passkey renamed to %q on %s", name, port)
	return nil
}

func (a *App) DeletePasskey(port, id string) error {
	d, err := a.passkeyDevice(port)
	if err != nil {
		return err
	}
	if err := d.Delete(id); err != nil {
		return err
	}
	a.logf("warn", "[Passkey] Passkey deleted from the device on %s", port)
	return nil
}

func (a *App) SetPasskeyPIN(port, pin string) error {
	d, err := a.passkeyDevice(port)
	if err != nil {
		return err
	}
	if err := d.SetPIN(pin); err != nil {
		return err
	}
	a.logf("info", "[Passkey] PIN set on %s", port)
	return nil
}

func (a *App) ChangePasskeyPIN(port, oldPIN, newPIN string) error {
	d, err := a.passkeyDevice(port)
	if err != nil {
		return err
	}
	if err := d.ChangePIN(oldPIN, newPIN); err != nil {
		return err
	}
	a.logf("info", "[Passkey] PIN changed on %s", port)
	return nil
}

func (a *App) SetPasskeyTouch(port, mode string) error {
	d, err := a.passkeyDevice(port)
	if err != nil {
		return err
	}
	if err := d.SetTouch(mode); err != nil {
		return err
	}
	a.logf("info", "[Passkey] Touch confirmation on %s: %s", port, mode)
	return nil
}

func (a *App) ResetPasskeyDevice(port string) error {
	d, err := a.passkeyDevice(port)
	if err != nil {
		return err
	}
	if err := d.Reset(); err != nil {
		return err
	}
	a.logf("warn", "[Passkey] All passkeys and the PIN were erased on %s", port)
	return nil
}

func (a *App) WinkPasskeyDevice(port string) error {
	d, err := a.passkeyDevice(port)
	if err != nil {
		return err
	}
	return d.Wink()
}

func (a *App) UpdatePasskeyFirmware(port string) error {
	a.romBusy.Add(1)
	defer a.romBusy.Add(-1)
	d, err := a.passkeyDevice(port)
	if err != nil {
		return err
	}
	status, err := d.Status()
	if err != nil {
		return err
	}
	if status.Firmware != FirmwarePasskey || status.Combined {
		return errors.New("select a standalone Passkey device; combined devices use the Vault firmware updater")
	}
	image, ok := releaseImage(status.Chip, FirmwarePasskey, "ota")
	if !ok {
		return fmt.Errorf("no Passkey OTA firmware is available for %s in the latest firmware release", status.Chip)
	}
	if err := esp.ValidateImageForChip(image, status.Chip); err != nil {
		return err
	}
	a.progress("passkeyupdate", 0, len(image), "Uploading signed Passkey firmware…")
	if err := d.UpdateFirmware(image, func(done, total int) {
		a.progress("passkeyupdate", done, total, "Uploading signed Passkey firmware…")
	}); err != nil {
		return err
	}
	a.logf("info", "[Passkey] Signed Passkey firmware update accepted on %s", port)
	return nil
}
