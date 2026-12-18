package espcrypt

import (
	"encoding/base64"
	"errors"
)

// HardenState is the board's own answer to "can the next hardening step
// run": the chip key (an eFuse secret that seals its data) and secure boot
// (only firmware signed with the release key starts). Firmware 0.1.54 on,
// ESP32-S3 only.
type HardenState struct {
	Supported         bool   `json:"supported"`
	ChipKey           bool   `json:"chipKey"`
	ChipKeyOn         bool   `json:"chipKeyOn"`
	SecureBoot        bool   `json:"secureBoot"`
	Unlocked          bool   `json:"unlocked"`
	ChipKeyBlocked    string `json:"chipKeyBlocked"`
	SecureBootBlocked string `json:"secureBootBlocked"`
	BootloaderMax     int    `json:"bootloaderMax"`
}

func (d *Device) HardenState() (HardenState, error) {
	var out HardenState
	err := d.call(request{Command: "harden_check"}, &out)
	return out, err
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
