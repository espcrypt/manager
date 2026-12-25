package firmware

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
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

// CheckLoader refuses boards that would not start espcrypt after an install,
// or that would lose data the user wants to keep. ownFile: the image is not
// the one of a release.
func CheckLoader(l *esp.Loader, keepData, ownFile bool) error {
	switch {
	case !l.SecurityInfoAvailable:
		return errors.New("could not read ROM security state; refusing to erase or flash this device")
	case l.FlashEncrypted:
		return errors.New("flash encryption is on: this chip cannot be erased or installed again")
	case l.SecureBoot && !l.OwnKeys:
		return errors.New("secure boot of another maker is on: this chip does not start espcrypt")
	case keepData && (l.SecureBoot || l.ChipKey):
		return errors.New("this espvault keeps its data sealed with its chip; update it with a signed update from the app, not over USB download mode")
	case l.SecureBoot && ownFile:
		return errors.New("secure boot is on: only the firmware of a release can be installed, not a file")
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

// The bootloader is before the partition table. espcrypt uses the first 4 MB.
const tableStart, flashUsed = 0x8000, 4 << 20

// WriteFactory writes a factory image. With keepData the NVS partition, which
// holds the Vault data, is left as it is. Without it all of the flash that
// espcrypt uses is erased: what was on the board is gone.
func WriteFactory(l *esp.Loader, data []byte, keepData bool, progress esp.Progress) error {
	if !keepData {
		if l.ChipKey && !KnowsChipKey(data) {
			return ErrTooOldForSealed
		}
		whole := data
		if n := min(l.FlashLen, flashUsed) - len(data); n > 0 {
			whole = append(slices.Clip(data), bytes.Repeat([]byte{0xFF}, n)...)
		}
		if !l.SecureBoot {
			return l.WriteFlash(whole, 0, progress)
		}
		// The chip only starts the signed bootloader it has: that one stays.
		return l.WriteFlash(whole[tableStart:], tableStart, progress)
	}
	if len(data) <= NVSEnd {
		return errors.New("factory image is too small")
	}
	if err := l.WriteFlash(data[:NVSStart], 0, nil); err != nil {
		return err
	}
	return l.WriteFlash(data[NVSEnd:], NVSEnd, progress)
}

// WaitForAnswer waits until a board answers as an espvault. After an install in
// secure download mode somebody first has to unplug it: the chip cannot leave
// that mode in another way when BOOT started it.
func WaitForAnswer(timeout time.Duration) error {
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(time.Second) {
		ports, err := esp.ListPorts()
		if err != nil {
			continue
		}
		for _, p := range ports {
			if !p.Vault && !p.USBJTAG {
				continue
			}
			d := &espcrypt.Device{Port: p.Name}
			st, err := d.Status()
			d.Close()
			if err == nil && !st.Initialized {
				return nil
			}
		}
	}
	return errors.New("the firmware is installed, but the board did not start it yet: unplug it and plug it in again, without pressing BOOT")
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
