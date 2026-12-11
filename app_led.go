package main

import (
	"errors"

	"espcrypt/internal/espcrypt"
)

func (a *App) ledDevice() (*espcrypt.Device, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry := a.vaultdevs[a.activeVaultID]
	if entry == nil {
		return nil, "", errors.New("select a connected espvault")
	}
	return entry.Device, entry.Info.Label, nil
}

func (a *App) GetLEDSettings() (espcrypt.LEDSettings, error) {
	d, _, err := a.ledDevice()
	if err != nil {
		return espcrypt.LEDSettings{}, err
	}
	return d.LEDSettings()
}

func (a *App) SetLEDBrightness(levels map[string]int) (espcrypt.LEDSettings, error) {
	d, label, err := a.ledDevice()
	if err != nil {
		return espcrypt.LEDSettings{}, err
	}
	for name, level := range levels {
		if level < 0 || level > 255 {
			return espcrypt.LEDSettings{}, errors.New("LED brightness for " + name + " is out of range")
		}
	}
	out, err := d.SetLEDBrightness(levels)
	if err != nil {
		return out, err
	}
	a.logf("info", "[LED] Brightness saved on %s", label)
	return out, nil
}
