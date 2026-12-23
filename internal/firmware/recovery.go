package firmware

import (
	"errors"
	"fmt"
	"time"

	"espcrypt/internal/esp"
	"espcrypt/internal/espcrypt"
)

// Update sends a signed image to the board dev is connected to. A board with
// a recovery is restarted into that first, and left is called: dev is gone
// then. The recovery writes the firmware and never touches the storage.
func Update(dev *espcrypt.Device, st espcrypt.DeviceStatus, image []byte, left func(), progress func(done, total int)) error {
	if !st.RecoveryUpdates {
		return dev.UpdateFirmware(image, progress)
	}
	if err := dev.StartRecovery(); err != nil {
		return err
	}
	left()
	rec, _, err := FindRecovery(st.DeviceID, 40*time.Second)
	if err != nil {
		return err
	}
	defer rec.Close()
	return rec.UpdateFirmware(image, progress)
}

// FindRecovery waits for a board in its recovery on USB: the one with this
// id, or any when id is empty.
func FindRecovery(id string, timeout time.Duration) (*espcrypt.Device, espcrypt.DeviceStatus, error) {
	for deadline := time.Now().Add(timeout); ; time.Sleep(500 * time.Millisecond) {
		ports, _ := esp.ListPorts()
		for _, p := range ports {
			if !p.USBJTAG {
				continue
			}
			d := &espcrypt.Device{Port: p.Name}
			st, err := d.Status()
			if err == nil && st.Recovery && (id == "" || st.DeviceID == id) {
				return d, st, nil
			}
			d.Close()
		}
		if time.Now().After(deadline) {
			return nil, espcrypt.DeviceStatus{}, errors.New("the board did not come back in its recovery; unplug it, plug it in again and try once more. Its data is not touched")
		}
	}
}

// Restore puts the latest firmware back on a board that is in its recovery.
func Restore(dev *espcrypt.Device, st espcrypt.DeviceStatus, progress func(done, total int)) error {
	fw := Vault
	if st.Chip == "ESP32-S3" {
		fw = VaultKey
	}
	image, ok := Image(st.Chip, fw, "ota")
	if !ok {
		return fmt.Errorf("no %s firmware for %s could be downloaded", DisplayName(fw), st.Chip)
	}
	if err := esp.ValidateImageForChip(image, st.Chip); err != nil {
		return err
	}
	if err := Reads(st, image); err != nil {
		return err
	}
	return dev.UpdateFirmware(image, progress)
}
