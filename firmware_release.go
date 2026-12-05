package main

import "espcrypt/internal/firmware"

// The firmware releases live in internal/firmware, shared with the command line.

const (
	FirmwareVault    = firmware.Vault
	FirmwarePasskey  = firmware.Passkey
	FirmwareVaultKey = firmware.VaultKey
)

var (
	firmwareDisplayName = firmware.DisplayName
	firmwareDir         = firmware.Dir
	releaseImage        = firmware.Image
	hasAppDescriptor    = firmware.HasAppDescriptor
	factoryBootable     = firmware.FactoryBootable
	notBootableError    = firmware.NotBootableError
	appDescription      = firmware.AppDescription
)

type FirmwareRelease struct {
	Firmware string `json:"firmware"`
	Chip     string `json:"chip"`
	Version  string `json:"version"`
	Built    string `json:"built"`
	Size     int    `json:"size"`
	Release  string `json:"release"`
	OTA      bool   `json:"ota"`
	// Bootable is false for images the ESP-IDF bootloader would refuse
	// (no app descriptor); the app never installs those.
	Bootable bool `json:"bootable"`
}

func (a *App) ListFirmwareReleases() []FirmwareRelease {
	list, err := firmware.List()
	if err != nil {
		a.logf("warn", "[ESP32] %v", err)
		return nil
	}
	if err := firmware.LastError(); err != nil && len(list) > 0 {
		a.logf("warn", "[ESP32] Could not check for a newer firmware release, showing %s: %v", list[0].Release, err)
	}
	out := make([]FirmwareRelease, len(list))
	for i, r := range list {
		out[i] = FirmwareRelease(r)
	}
	return out
}
