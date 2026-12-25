package app

// The secure boot wizard: two permanent steps on an ESP32-S3 or C3, each done by
// the board's own firmware after its checks and a BOOT press. No download
// mode is needed; the board restarts after each step and the app waits for
// it to come back over USB, then checks the result.

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/firmware"
	"espcrypt/internal/front"

)

type HardenView struct {
	Label      string `json:"label"`
	Chip       string `json:"chip"`
	Version    string `json:"version"`
	USB        bool   `json:"usb"`
	ChipKey    bool   `json:"chipKey"`
	SecureBoot bool   `json:"secureBoot"`
	// Step: "unsupported", "update", "usb", "unlock", "chipkey",
	// "secureboot", "done" or "blocked" (Reason says why).
	Step   string `json:"step"`
	Reason string `json:"reason"`
}

func (a *App) hardenEntry() (*vaultDeviceConnection, espcrypt.DeviceStatus, error) {
	entry, err := a.activeVault()
	if err != nil {
		return nil, espcrypt.DeviceStatus{}, err
	}
	st, err := entry.Device.Status()
	if err != nil {
		return nil, st, err
	}
	return entry, st, nil
}

func (a *App) HardenState() (HardenView, error) {
	entry, st, err := a.hardenEntry()
	if err != nil {
		return HardenView{}, err
	}
	v := HardenView{
		Label: entry.Info.Label, Chip: st.Chip, Version: st.Version,
		USB: !isRemotePort(entry.Info.Port), SecureBoot: st.SecureBoot,
		ChipKey: st.ChipKey != nil && st.ChipKey.State == "on",
	}
	switch {
	case st.SecureBoot && v.ChipKey:
		v.Step = "done"
		return v, nil
	case firmware.SecureBootChips[st.Chip] == 0:
		v.Step, v.Reason = "unsupported", "Only the ESP32-S3 and ESP32-C3 have the chip key and secure boot here."
		return v, nil
	case !st.Hardening:
		v.Step, v.Reason = "update", fmt.Sprintf("Firmware %s cannot do this yet. Update the firmware first.", st.Version)
		return v, nil
	case !v.USB:
		v.Step, v.Reason = "usb", "Connect the board with USB: this is never done over Wi-Fi."
		return v, nil
	}
	hs, err := entry.Device.HardenState()
	if err != nil {
		return v, err
	}
	if !hs.Supported {
		v.Step, v.Reason = "unsupported", "This firmware build has no secure boot support."
		return v, nil
	}
	// A board that was never set up (no passphrase yet, for instance one
	// that is going to be sold) can be hardened as it is.
	if !hs.Unlocked && (st.Initialized || !st.BoardOptions) {
		v.Step, v.Reason = "unlock", "Unlock the board first."
		if !st.Initialized {
			v.Reason = "Update the firmware first: this version only does this once a passphrase is set."
		}
		return v, nil
	}
	switch {
	case !hs.ChipKey:
		v.Step, v.Reason = "chipkey", hs.ChipKeyBlocked
	case !hs.SecureBoot:
		v.Step, v.Reason = "secureboot", hs.SecureBootBlocked
		if v.Reason != "" && hs.WrDis != 0 {
			v.Reason += fmt.Sprintf(" (eFuse write protections: 0x%08x)", hs.WrDis)
		}
	default:
		v.Step = "done"
	}
	if v.Reason != "" {
		v.Step = "blocked:" + v.Step
	}
	return v, nil
}

// hardenReady runs every check the app can make before a step.
func (a *App) hardenReady(step string) (*vaultDeviceConnection, error) {
	v, err := a.HardenState()
	if err != nil {
		return nil, err
	}
	if v.Step != step {
		if v.Reason != "" {
			return nil, errors.New(v.Reason)
		}
		return nil, fmt.Errorf("this step is not next (%s)", v.Step)
	}
	return a.activeVault()
}

// EnableChipKey: step 1. Returns once the board is back with its data
// sealed with the new chip key.
func (a *App) EnableChipKey() error {
	entry, err := a.hardenReady("chipkey")
	if err != nil {
		return err
	}
	a.logf("info", "[ESP32] Turning on the chip key of %s: press BOOT on the board", entry.Info.Label)
	if err := entry.Device.BurnChipKey(); err != nil {
		return hardenError(err)
	}
	a.logf("info", "[ESP32] Chip key burned; %s restarts and seals its data", entry.Info.Label)
	return a.waitHardened(entry, func(st espcrypt.DeviceStatus) error {
		if st.ChipKey == nil || st.ChipKey.State != "on" {
			state := "unknown"
			if st.ChipKey != nil {
				state = st.ChipKey.State
			}
			return fmt.Errorf("the board came back, but its chip key is %q", state)
		}
		return nil
	})
}

// EnableSecureBoot: step 2. Returns once the board is back with secure boot on.
func (a *App) EnableSecureBoot() error {
	entry, err := a.hardenReady("secureboot")
	if err != nil {
		return err
	}
	image, release, err := firmware.SecureBootloader(entry.Info.Chip)
	if err != nil {
		return err
	}
	a.logf("info", "[ESP32] Sending the secure boot bootloader of %s to %s: press BOOT on the board", release, entry.Info.Label)
	if err := entry.Device.InstallSecureBootloader(image); err != nil {
		return hardenError(err)
	}
	a.logf("info", "[ESP32] Bootloader written; %s restarts and turns secure boot on", entry.Info.Label)
	return a.waitHardened(entry, func(st espcrypt.DeviceStatus) error {
		if !st.SecureBoot {
			return errors.New("the board came back, but secure boot is not on")
		}
		return nil
	})
}

func hardenError(err error) error {
	if err != nil && strings.Contains(err.Error(), "unknown command") {
		return errors.New("this firmware cannot do this yet; update it first")
	}
	return err
}

func (a *App) waitHardened(entry *vaultDeviceConnection, check func(espcrypt.DeviceStatus) error) error {
	return a.waitRestarted(entry, 90*time.Second, func(st espcrypt.DeviceStatus) error {
		if err := check(st); err != nil {
			return err
		}
		a.logf("info", "[ESP32] %s is back: chip key %v, secure boot %v", entry.Info.Label, st.ChipKey != nil && st.ChipKey.State == "on", st.SecureBoot)
		return nil
	})
}

// waitRestarted lets go of the board while it restarts (USB disconnects),
// waits for it to come back and checks the result.
func (a *App) waitRestarted(entry *vaultDeviceConnection, wait time.Duration, check func(espcrypt.DeviceStatus) error) error {
	id := entry.Info.ID
	a.mu.Lock()
	if a.vaultdevs[id] == entry {
		delete(a.vaultdevs, id)
	}
	if a.activeVaultID == id {
		a.activeVaultID = ""
	}
	a.mu.Unlock()
	entry.Device.Close()
	front.Emit("devices:changed", nil)
	front.Emit("device:changed", false)
	time.Sleep(2 * time.Second)
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(time.Second) {
		e := a.vaultEntry(id)
		if e == nil {
			if !a.GetSettings().AutoConnect {
				_ = a.ConnectVaultDevice(entry.Info.Port)
			}
			continue
		}
		st, err := e.Device.Status()
		if err != nil {
			continue
		}
		a.mu.Lock()
		if a.activeVaultID == "" {
			a.activeVaultID = id
		}
		a.mu.Unlock()
		front.Emit("devices:changed", nil)
		return check(st)
	}
	return errors.New("the board did not come back; unplug it and plug it in again, then look at Firmware")
}
