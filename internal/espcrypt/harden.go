package espcrypt

import (
	"encoding/base64"
	"errors"
)

// HardenState is the board's own answer to "can the next hardening step
// run": the chip key (an eFuse secret that seals its data) and secure boot
// (only firmware signed with the release key starts). Firmware 0.1.54 on
// for the ESP32-S3, 0.1.68 on for the ESP32-C3.
type HardenState struct {
	Supported         bool   `json:"supported"`
	ChipKey           bool   `json:"chipKey"`
	ChipKeyOn         bool   `json:"chipKeyOn"`
	SecureBoot        bool   `json:"secureBoot"`
	Unlocked          bool   `json:"unlocked"`
	// Initialized: the board has a passphrase (or "no passphrase") set up.
	// One that was never set up may be hardened without unlocking (0.1.62+).
	Initialized       bool   `json:"initialized"`
	ChipKeyBlocked    string `json:"chipKeyBlocked"`
	SecureBootBlocked string `json:"secureBootBlocked"`
	BootloaderMax     int    `json:"bootloaderMax"`
	WrDis             uint32 `json:"wrDis"`
}

func (d *Device) HardenState() (HardenState, error) {
	var out HardenState
	err := d.call(request{Command: "harden_check"}, &out)
	return out, err
}

// SetPassphrase turns the board's passphrase off (on=false; pin is the
// current one, empty on a board that was never set up) or on again with
// newPIN. Both ask for BOOT pressed and then held on the board.
func (d *Device) SetPassphrase(on bool, pin, newPIN string) error {
	defer d.forgetStatus()
	mode := "off"
	if on {
		mode = "on"
	}
	return d.call(request{Command: "passphrase_mode", Label: mode, PIN: pin, NewPIN: newPIN}, nil)
}

// SetBoardConfirm turns the BOOT confirmation of dangerous steps on or off
// (off asks for BOOT one last time). eFuse steps always ask.
func (d *Device) SetBoardConfirm(on bool) error {
	defer d.forgetStatus()
	mode := "off"
	if on {
		mode = "on"
	}
	return d.call(request{Command: "confirm_mode", Label: mode}, nil)
}

// FactoryReset has the board erase everything on it, after BOOT is pressed and
// then held for five seconds. It works locked, over USB only. The board
// restarts and erases before it answers again. Firmware 0.1.75 on.
func (d *Device) FactoryReset() error {
	defer d.forgetStatus()
	return d.call(request{Command: "factory_reset"}, nil)
}

// BurnChipKey burns a random secret into the chip's eFuses (after a BOOT
// press on the board). Permanent. The board restarts and seals its data.
func (d *Device) BurnChipKey() error {
	return d.call(request{Command: "chip_key_burn"}, nil)
}

// InstallSecureBootloader sends the release's signed secure boot bootloader.
// The board checks it, asks for a BOOT press, writes it and restarts; as it
// starts, the bootloader turns secure boot on. Permanent.
func (d *Device) InstallSecureBootloader(image []byte) error {
	if len(image) < 8192 || len(image) > 0x8000 || len(image)%4096 != 0 {
		return errors.New("the secure boot bootloader has the wrong size")
	}
	if err := d.call(request{Command: "secure_boot_begin", Size: len(image)}, nil); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_ = d.call(request{Command: "secure_boot_abort"}, nil)
		}
	}()
	const chunk = 4096
	for off := 0; off < len(image); off += chunk {
		if err := d.call(request{Command: "secure_boot_write", Data: base64.StdEncoding.EncodeToString(image[off : off+chunk])}, nil); err != nil {
			return err
		}
	}
	done = true
	return d.call(request{Command: "secure_boot_end"}, nil)
}
