package firmware

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"espcrypt/internal/esp"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/passkey"
)

// The Vault data lives in the NVS partition; an install that keeps it
// leaves this range alone. It is the nvs entry of the partition table in
// every factory image; a smaller range here would erase part of the data.
const NVSStart, NVSEnd = 0x9000, 0x70000

// Connect opens the ROM bootloader of the board on port, retrying while the
// port is busy, and switches to baud when it is faster than 115200.
func Connect(port string, mode esp.ResetMode, baud int, log func(string)) (*esp.Loader, error) {
	if port == "" {
		return nil, errors.New("choose a serial port")
	}
	if mode == "" {
		mode = esp.ResetAuto
	}
	if log == nil {
		log = func(string) {}
	}
	var l *esp.Loader
	var err error
	retried := false
	for deadline := time.Now().Add(8 * time.Second); ; {
		l, err = esp.Connect(port, mode, log)
		if err == nil || time.Now().After(deadline) {
			break
		}
		if !strings.Contains(strings.ToLower(err.Error()), "busy") {
			if retried {
				break
			}
			retried = true
			log(err.Error() + "; retrying")
			time.Sleep(time.Second)
			continue
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	if baud > 115200 {
		if err := l.ChangeBaud(baud); err != nil {
			log(fmt.Sprintf("could not set baud rate %d (%v), continuing at 115200", baud, err))
		}
	}
	return l, nil
}

// LeavePasskey restarts a board running the standalone passkey firmware into
// its ROM download mode, and returns the port it comes back on. Other boards
// are returned as they are.
func LeavePasskey(port string, mode esp.ResetMode, log func(string)) (string, esp.ResetMode, error) {
	ports, err := esp.ListPorts()
	if err != nil {
		return port, mode, nil
	}
	isPasskey := false
	before := map[string]bool{}
	for _, p := range ports {
		before[strings.ToUpper(p.Name)] = true
		if strings.EqualFold(p.Name, port) && p.Passkey {
			isPasskey = true
		}
	}
	if !isPasskey {
		return port, mode, nil
	}
	if log != nil {
		log(port + " runs the passkey firmware; restarting it into download mode")
	}
	if err := (&passkey.Device{Port: port}).RebootToDownload(); err != nil {
		return port, mode, fmt.Errorf("could not restart the passkey board into download mode: %w", err)
	}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		ports, err := esp.ListPorts()
		if err != nil {
			continue
		}
		for _, p := range ports {
			rom := p.VID == "303A" && !p.Passkey
			if rom && (!before[strings.ToUpper(p.Name)] || strings.EqualFold(p.Name, port)) {
				time.Sleep(500 * time.Millisecond)
				return p.Name, esp.ResetManual, nil
			}
		}
	}
	return port, mode, errors.New("the passkey board did not come back in download mode; hold BOOT while plugging it in and try again")
}

// CheckLoader refuses boards whose security state is unknown or locked down.
func CheckLoader(l *esp.Loader) error {
	if !l.SecurityInfoAvailable {
		return errors.New("could not read ROM security state; refusing to erase or flash this device")
	}
	if l.SecureBoot || l.FlashEncrypted {
		return errors.New("this device already has Secure Boot or flash encryption enabled; install updates through signed OTA")
	}
	if l.ChipKey {
		return errors.New("this espvault keeps its data sealed with its chip; update it with a signed update from the app, not over USB download mode")
	}
	return nil
}

// FactoryFor is the factory image to install: data when given, else the
// release image of fw ("" picks espcrypt on an ESP32-S3, espcrypt lite on
// the others). It returns the image and the firmware it is.
func FactoryFor(l *esp.Loader, fw string, data []byte) ([]byte, string, error) {
	if fw == "" {
		fw = Vault
		if l.Chip == "ESP32-S3" {
			fw = VaultKey
		}
	}
	if data == nil {
		img, ok := Image(l.Chip, fw, "factory")
		if !ok {
			if fw != Vault {
				return nil, fw, fmt.Errorf("%s needs an ESP32-S3; this board is an %s", DisplayName(fw), l.Chip)
			}
			return nil, fw, fmt.Errorf("no espcrypt firmware for %s could be downloaded (supported: ESP32-C3, ESP32-C6 and ESP32-S3; it needs internet once)", l.Chip)
		}
		data = img
	}
	if err := esp.ValidateFactoryImageForChip(data, l.Chip); err != nil {
		return nil, fw, err
	}
	if !FactoryBootable(data) {
		return nil, fw, NotBootableError(fmt.Sprintf("The %s factory image for %s", DisplayName(fw), l.Chip))
	}
	if len(data) > l.FlashLen {
		return nil, fw, fmt.Errorf("factory image is %d MB but this board has %d MB flash", (len(data)+(1<<20)-1)>>20, l.FlashLen>>20)
	}
	return data, fw, nil
}

// WriteFactory writes a factory image. With keepData the NVS partition, which
// holds the Vault data, is left as it is.
func WriteFactory(l *esp.Loader, data []byte, keepData bool, progress esp.Progress) error {
	if !keepData {
		return l.WriteFlash(data, 0, progress)
	}
	if len(data) <= NVSEnd {
		return errors.New("factory image is too small")
	}
	if err := l.WriteFlash(data[:NVSStart], 0, nil); err != nil {
		return err
	}
	return l.WriteFlash(data[NVSEnd:], NVSEnd, progress)
}

// WaitForBoard waits until an espcrypt board is back on USB after a flash.
func WaitForBoard(timeout time.Duration) error {
	romSeen := false
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		ports, err := esp.ListPorts()
		if err != nil {
			continue
		}
		for _, p := range ports {
			if p.VID == "303A" && p.PID == "1001" {
				romSeen = true
			}
			if p.Vault {
				return nil
			}
		}
	}
	if romSeen {
		return errors.New("the board stayed in ROM download mode (USB JTAG 303A:1001)")
	}
	return errors.New("the board did not come back on USB; unplug and reconnect it")
}

// Of is the Vault firmware a board runs, for updates.
func Of(st espcrypt.DeviceStatus) string {
	switch st.Firmware {
	case VaultKey, "vaultkey":
		return VaultKey
	case Vault, "vault":
		return Vault
	}
	if st.Passkey {
		return VaultKey
	}
	return Vault
}
