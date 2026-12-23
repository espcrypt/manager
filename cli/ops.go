package main

// What the commands and the terminal UI both do with a board. The commands in
// commands.go and the pages in tui_*.go only ask the questions around it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"espcrypt/internal/backup"
	"espcrypt/internal/esp"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/firmware"
	"espcrypt/internal/passkey"
	"espcrypt/internal/quickunlock"
	"espcrypt/internal/slots"
	"espcrypt/internal/sshagent"
	"espcrypt/internal/vault"
)

// serialKey is how a vault names the board that holds its keyfile.
func serialKey(st espcrypt.DeviceStatus) string { return st.Chip + " " + st.DeviceID }

// closeVaultsOf closes the vaults whose keyfile is on b, so nothing stays open
// when the board is locked, replaced or erased.
func closeVaultsOf(ctx context.Context, vm *vault.Manager, b *board) error {
	if _, err := vm.LockForDevice(ctx, serialKey(b.st)); err != nil {
		return fmt.Errorf("close the vaults that use %s first (files may be in use): %w", b.label(), err)
	}
	return nil
}

func lockBoard(ctx context.Context, vm *vault.Manager, b *board) error {
	if err := closeVaultsOf(ctx, vm, b); err != nil {
		return err
	}
	if err := b.dev.Lock(); err != nil {
		return err
	}
	b.st.Unlocked = false
	return nil
}

// mirrorPartners tells whether two boards are the two sides of the mirror and
// so hold the same keyfiles.
func mirrorPartners(x, y string) bool {
	c := currentMirror()
	if c.Main == "" || c.Backup == "" {
		return false
	}
	norm := func(s string) string { return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), ":", " ")) }
	x, y = norm(x), norm(y)
	m, b := norm(c.Main), norm(c.Backup)
	return (x == m && y == b) || (x == b && y == m)
}

// ---- passphrase ----

func wrongPassphrase(err error) bool {
	return err != nil && strings.Contains(err.Error(), "incorrect passphrase")
}

// quickSaved: the passphrase of this board is kept behind Touch ID or Windows
// Hello, by the app or by the command line.
func quickSaved(id string) bool {
	return quickunlock.Name != "" && !appSettingBool("noQuickUnlock") && quickunlock.Saved(id)
}

// quickUnlock unlocks a board with the passphrase kept behind Touch ID or
// Windows Hello and returns it.
func quickUnlock(b *board) (string, error) {
	secret, err := quickunlock.Open(b.st.DeviceID, "unlock your espvault")
	if err != nil {
		return "", err
	}
	defer slots.Wipe(secret)
	pin := string(secret)
	if err := b.dev.Unlock(pin); err != nil {
		if wrongPassphrase(err) {
			quickunlock.Forget(b.st.DeviceID)
			return "", errors.New("the passphrase of this espvault has changed; type it once")
		}
		return "", err
	}
	b.st.Unlocked = true
	return pin, nil
}

func setupPassphrase(b *board, pin string) error {
	st, err := b.dev.Status()
	if err != nil {
		return err
	}
	if st.Initialized {
		return errors.New("this espvault already has a passphrase; change it instead")
	}
	if !st.StorageReady {
		report("Preparing storage…", 0, 0)
		if err := b.dev.InitializeStorage(); err != nil {
			return err
		}
	}
	report("Setting the passphrase…", 0, 0)
	return b.dev.SetupPIN(pin)
}

func changeBoardPassphrase(b *board, old, pin string) error {
	if err := b.dev.ChangePIN(old, pin); err != nil {
		return err
	}
	quickunlock.Forget(b.st.DeviceID)
	return nil
}

// ---- codes and passwords ----

// slotHolds are the ways the last BOOT press can be held, as in the app.
var slotHolds = []int{0, 1000, 2000}

// freePattern is the first BOOT pattern no slot uses.
func freePattern(list []slots.Slot) (presses, hold int, ok bool) {
	used := map[[2]int]bool{}
	for _, s := range list {
		used[[2]int{s.BootPresses, s.BootHoldMS}] = true
	}
	for _, hold := range slotHolds {
		for n := 1; n <= 8; n++ {
			if !used[[2]int{n, hold}] {
				return n, hold, true
			}
		}
	}
	return 1, 0, false
}

// canType: the board types codes and passwords itself when BOOT is pressed.
func canType(st espcrypt.DeviceStatus) bool {
	return st.Firmware == "espcrypt" || st.Firmware == "vaultkey" || st.Passkey
}

// addImported stores imported accounts, each with the next free BOOT pattern.
func addImported(store slots.Store, items []slots.ImportItem) (int, error) {
	for i, it := range items {
		list, err := slots.List(store)
		if err != nil {
			return i, err
		}
		n, hold, ok := freePattern(list)
		if !ok {
			return i, errors.New("no free BOOT pattern left")
		}
		if _, err := slots.AddTOTP(store, it.Label, it.Secret, it.Algorithm, it.Digits, it.Period, n, hold); err != nil {
			return i, fmt.Errorf("%s: %w", it.Label, err)
		}
	}
	return len(items), nil
}

// ---- keyfiles ----

func newKeyfile(d *espcrypt.Device, label string, size int) error {
	if label = strings.TrimSpace(label); label == "" {
		return errors.New("give the keyfile a name")
	}
	if size < 32 || size > espcrypt.MaxKeyfileBytes {
		return fmt.Errorf("a keyfile made on the board has 32 to %d bytes", espcrypt.MaxKeyfileBytes)
	}
	data, err := d.NewKeyfileBytes(size)
	if err != nil {
		return err
	}
	defer slots.Wipe(data)
	_, err = d.CreateDataObject(label, "VeraCrypt", true, data)
	return err
}

func importKeyfile(d *espcrypt.Device, path, label string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	defer slots.Wipe(data)
	if len(data) == 0 || len(data) > espcrypt.MaxKeyfileBytes {
		return "", fmt.Errorf("a keyfile has 1 to %d bytes", espcrypt.MaxKeyfileBytes)
	}
	if label = strings.TrimSpace(label); label == "" {
		label = filepath.Base(path)
	}
	_, err = d.CreateDataObject(label, "VeraCrypt", true, data)
	return label, err
}

func exportKeyfile(d *espcrypt.Device, id int, path string) error {
	if _, err := os.Stat(path); err == nil {
		return errors.New(path + " already exists")
	}
	data, err := d.ReadDataObject(byte(id))
	if err != nil {
		return err
	}
	defer slots.Wipe(data)
	return os.WriteFile(path, data, 0o600)
}

// vaultsWith names the vaults a keyfile opens.
func vaultsWith(views []vault.View, fid string) []string {
	var out []string
	for _, v := range views {
		if fid != "" && v.KeyfileFID == fid {
			out = append(out, v.Name)
		}
	}
	return out
}

// ---- SSH keys ----

func sshComment(label string) string {
	return strings.ReplaceAll(strings.TrimSpace(label), " ", "-") + "@espcrypt"
}

func publicKeyLine(k espcrypt.SSHKey) (line, fingerprint string, err error) {
	return sshagent.AuthorizedKey(k.Public, sshComment(k.Label))
}

// rememberedSSHKeys are the public keys the app saved when the board was
// unlocked, so a locked board still offers its keys.
func rememberedSSHKeys(st espcrypt.DeviceStatus, settings map[string]json.RawMessage) []espcrypt.SSHKey {
	var all map[string][]espcrypt.SSHKeyRecord
	_ = json.Unmarshal(settings["sshKeys"], &all)
	var out []espcrypt.SSHKey
	for _, c := range all[boardKey(st)] {
		if k, ok := c.SSHKey(); ok {
			out = append(out, k)
		}
	}
	return out
}

// ---- LED ----

var ledStates = []struct{ id, label, color string }{
	{"locked", "Locked", "#ff0000"},
	{"unlocked", "Unlocked", "#00ff00"},
	{"noPassphrase", "No passphrase yet", "#ff6000"},
	{"unlocking", "Unlocking", "#ff0000"},
	{"backupSync", "Backup and sync", "#ff0000"},
	{"updating", "Updating firmware", "#ff6000"},
	{"bootConfirm", "Waiting for BOOT", "#ffffff"},
	{"wireless", "Wireless only", "#0030ff"},
}

func ledPercent(level int) int { return (level*100 + 127) / 255 }
func ledLevel(percent int) int { return (percent*255 + 50) / 100 }

func ledBrightness(s espcrypt.LEDSettings, id string) int {
	if v, ok := s.Brightness[id]; ok {
		return ledPercent(v)
	}
	return ledPercent(s.Default)
}

// ledText: a percentage, or on/off for a board with a one-colour LED.
func ledText(s espcrypt.LEDSettings, id string) string {
	pct := ledBrightness(s, id)
	if !s.Adjustable {
		return onOffText(pct > 0)
	}
	return fmt.Sprintf("%d%%", pct)
}

func ledDefaults(s espcrypt.LEDSettings) map[string]int {
	out := map[string]int{}
	for _, st := range ledStates {
		out[st.id] = s.Default
	}
	return out
}

// ---- wireless ----

func setRadio(b *board, body map[string]any) error {
	if remote(b) {
		return errors.New("wireless settings change over USB only: plug the board in")
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return b.dev.Command("radio_set", "", string(data), "", "", nil)
}

func readRadio(b *board) (espcrypt.RadioStatus, error) {
	var r espcrypt.RadioStatus
	if remote(b) {
		st, err := b.dev.CachedStatus(5 * time.Second)
		if err != nil {
			return r, err
		}
		if st.Radio == nil {
			return r, errors.New("plug the board in to read its wireless settings")
		}
		return *st.Radio, nil
	}
	if err := b.dev.Command("radio_get", "", "", "", "", &r); err != nil {
		if strings.Contains(err.Error(), "unknown command") {
			return r, errors.New("this firmware has no Wi-Fi")
		}
		return r, err
	}
	return r, nil
}

// removeClient takes one paired computer off the board. This computer's own
// pairing goes from the command line's file too.
func removeClient(b *board, keyID string) error {
	if remote(b) {
		return errors.New("paired computers are removed over USB only: plug the board in")
	}
	if err := b.dev.Command("radio_unpair", keyID, "", "", "", nil); err != nil && !strings.Contains(err.Error(), "unknown pairing") {
		return err
	}
	s := loadCLIStore()
	id := strings.ToUpper(b.st.DeviceID)
	if s.Pairings[id].KeyID == keyID {
		delete(s.Pairings, id)
		delete(s.Hosts, id)
		return s.save()
	}
	return nil
}

func pairWith(b *board) error {
	s := loadCLIStore()
	id := strings.ToUpper(b.st.DeviceID)
	if old, ok := s.Pairings[id]; ok {
		_ = b.dev.Command("radio_unpair", old.KeyID, "", "", "", nil)
	}
	var p espcrypt.Pairing
	if err := b.dev.Command("radio_pair", pairLabel(), "", "", "", &p); err != nil {
		return err
	}
	if p.DeviceID == "" {
		p.DeviceID = b.st.DeviceID
	}
	s.Pairings[strings.ToUpper(p.DeviceID)] = pairing{Pairing: p}
	return s.save()
}

// ---- backup ----

// saveBackup writes a backup of b to dest, a folder or a file name. It returns
// the path and a note on what the backup leaves out.
func saveBackup(b *board, dest string) (path, note string, err error) {
	data, name, note, err := backup.Make(b.dev)
	if err != nil {
		return "", "", err
	}
	path = dest
	if info, err := os.Stat(dest); err == nil && info.IsDir() {
		path = filepath.Join(dest, name)
		for i := 2; ; i++ {
			if _, err := os.Stat(path); err != nil {
				break
			}
			path = filepath.Join(dest, strings.TrimSuffix(name, ".espcrypt")+"-"+strconv.Itoa(i)+".espcrypt")
		}
	} else if err == nil {
		return "", "", errors.New(dest + " already exists")
	}
	return path, note, os.WriteFile(path, data, 0o600)
}

// parts of a backup that go back once the board is unlocked.
type pendingParts struct {
	passkeys, slots, passwords string
	passwordBytes              int
}

func (p pendingParts) empty() bool { return p.passkeys == "" && p.slots == "" && p.passwords == "" }

// putBack restores the passkeys and slots of a backup on an unlocked board.
func (p pendingParts) putBack(b *board) string {
	var notes []string
	if p.passkeys != "" {
		if err := b.dev.ImportPasskeys(p.passkeys); err != nil {
			notes = append(notes, "passkeys not restored: "+err.Error())
		} else {
			notes = append(notes, "passkeys restored")
		}
	}
	if p.slots != "" {
		if err := b.dev.ImportSlots(p.slots); err != nil {
			notes = append(notes, "codes not restored: "+err.Error())
		} else {
			notes = append(notes, "codes restored")
		}
	}
	if p.passwords != "" {
		if err := b.dev.ImportPasswords(p.passwords, p.passwordBytes); err != nil {
			notes = append(notes, "passwords not restored: "+err.Error())
		} else {
			notes = append(notes, "passwords restored")
		}
	}
	return strings.Join(notes, "; ")
}

func prepareRestore(ctx context.Context, vm *vault.Manager, b *board) (espcrypt.DeviceStatus, error) {
	st, err := b.dev.Status()
	if err != nil {
		return st, err
	}
	if !st.StorageReady {
		if err := b.dev.InitializeStorage(); err != nil {
			return st, err
		}
	}
	return st, closeVaultsOf(ctx, vm, b)
}

// restoreAll replaces everything on b with a whole backup.
func restoreAll(ctx context.Context, vm *vault.Manager, b *board, f *backup.File, data []byte) (string, pendingParts, error) {
	var p pendingParts
	st, err := prepareRestore(ctx, vm, b)
	if err != nil {
		return "", p, err
	}
	if err := b.dev.ImportContainer(data, f.Rev); err != nil {
		return "", p, err
	}
	msg := "Backup restored and still unlocked: it uses the same passphrase."
	after, _ := b.dev.Status()
	b.st.Unlocked = after.Unlocked
	if !after.Unlocked {
		quickunlock.Forget(st.DeviceID)
		msg = "Backup restored. Unlock the board with the passphrase that was in use when the backup was made."
	}
	if f.Passkeys != "" {
		if st.Passkey {
			p.passkeys = f.Passkeys
		} else {
			msg += " The passkeys need espcrypt firmware (ESP32-S3) on this board."
		}
	}
	if f.Passwords != "" {
		if st.PasswordStore {
			p.passwords, p.passwordBytes = f.Passwords, f.PasswordBytes
		} else {
			msg += " The passwords need newer firmware on this board."
		}
	}
	if f.Slots != "" {
		if st.TOTP {
			p.slots = f.Slots
		} else {
			msg += fmt.Sprintf(" The %d codes are not restored: they need espcrypt on an ESP32-S3.", f.SlotCount)
		}
	}
	return msg, p, nil
}

// restoreSome puts the chosen entries of an opened backup on b, sealed with
// the passphrase of b itself.
func restoreSome(ctx context.Context, vm *vault.Manager, b *board, o *backup.Opened, picked []int, passkeys, slotsToo bool, pass string) (string, error) {
	st, err := b.dev.Status()
	if err != nil {
		return "", err
	}
	part, err := o.Build(b.dev, st, b.label(), picked, passkeys, slotsToo, pass)
	if err != nil {
		return "", err
	}
	if _, err := prepareRestore(ctx, vm, b); err != nil {
		return "", err
	}
	if err := b.dev.ImportContainer(part.Blob, part.Rev); err != nil {
		return "", err
	}
	msg := fmt.Sprintf("Restored %d of %d entries.", len(picked), len(o.Entries))
	if err := b.dev.Unlock(pass); err != nil {
		return msg + " Unlock the board with its passphrase to use them.", nil
	}
	b.st.Unlocked = true
	msg += " The board keeps its own passphrase and is unlocked."
	if n := (pendingParts{part.Passkeys, part.Slots, part.Passwords, part.PasswordBytes}).putBack(b); n != "" {
		msg += " " + n + "."
	}
	return msg, nil
}

// ---- firmware ----

type flashJob struct {
	port  string
	mode  esp.ResetMode
	baud  int
	fw    string // "" = what fits the chip
	image []byte // nil = the latest release
	keep  bool
	// noTouch: passkey sign-ins do not wait for a BOOT press.
	noTouch bool
}

// resetModes are the ways into the bootloader, by the name the app gives them.
var resetModes = []struct {
	mode        esp.ResetMode
	flag, label string
}{{esp.ResetAuto, "auto", "automatic"}, {esp.ResetUSBJTAG, "usb", "native USB"},
	{esp.ResetClassic, "uart", "USB-UART"}, {esp.ResetManual, "manual", "already in download mode"}}

// flash installs firmware over USB. The caller has closed the board on the port.
func (j flashJob) flash(log func(string)) (string, error) {
	p, mode, err := firmware.LeavePasskey(j.port, j.mode, log)
	if err != nil {
		return "", err
	}
	l, err := firmware.Connect(p, mode, j.baud, log)
	if err != nil {
		return "", err
	}
	defer l.Close()
	if err := firmware.CheckLoader(l); err != nil {
		l.HardReset()
		return "", err
	}
	report("Getting the firmware…", 0, 0)
	img, fw, err := firmware.FactoryFor(l, j.fw, j.image)
	if err != nil {
		l.HardReset()
		return "", err
	}
	err = firmware.WriteFactory(l, img, j.keep, func(done, total int) { report("Writing "+firmware.DisplayName(fw)+"…", done, total) })
	l.HardReset()
	if err != nil {
		return "", err
	}
	report("Waiting for the board to restart…", 0, 0)
	if err := firmware.WaitForBoard(20 * time.Second); err != nil {
		return "", fmt.Errorf("written and verified, but: %w", err)
	}
	msg := fmt.Sprintf("%s installed on the %s", firmware.DisplayName(fw), l.Chip)
	if j.keep {
		msg += "; its data was kept"
	} else if j.noTouch && fw == firmware.VaultKey {
		if err := turnTouchOff(); err != nil {
			msg += "; the BOOT press for passkeys is still on: " + err.Error()
		}
	}
	return msg, nil
}

// turnTouchOff finds the security key that was just installed and makes the
// BOOT press optional.
func turnTouchOff() error {
	for i := 0; i < 20; i++ {
		time.Sleep(1500 * time.Millisecond)
		ports, _ := esp.ListPorts()
		for _, p := range ports {
			if !p.Passkey {
				continue
			}
			d := &passkey.Device{Port: p.Name}
			if st, err := d.Status(); err == nil && st.Credentials == 0 && st.Touch == "button" {
				return d.SetTouch("auto")
			}
		}
	}
	return errors.New("the security key did not answer")
}

// errNeedsFlash: the running firmware did not take the update; the same release
// can still go on over USB, keeping the data.
type errNeedsFlash struct {
	fw  string
	err error
}

func (e errNeedsFlash) Error() string { return e.err.Error() }

// latestFor is the newest release for a board, if it can be installed.
func latestFor(list []firmware.Release, st espcrypt.DeviceStatus) (firmware.Release, bool) {
	fw := firmware.Of(st)
	for _, r := range list {
		if r.Chip == st.Chip && r.Firmware == fw && r.Bootable {
			return r, true
		}
	}
	return firmware.Release{}, false
}

// updateFirmware installs a signed update; nil is the latest release.
func updateFirmware(ctx context.Context, vm *vault.Manager, b *board, data []byte) (string, error) {
	st, err := b.dev.Status()
	if err != nil {
		return "", err
	}
	fw, release := firmware.Of(st), data == nil
	if release {
		report("Getting the update…", 0, 0)
		img, ok := firmware.Image(st.Chip, fw, "ota")
		if !ok {
			return "", fmt.Errorf("no %s update for %s could be downloaded", firmware.DisplayName(fw), st.Chip)
		}
		data = img
	}
	if err := esp.ValidateImageForChip(data, st.Chip); err != nil {
		return "", err
	}
	if !firmware.HasAppDescriptor(data) {
		return "", firmware.NotBootableError("The " + firmware.DisplayName(fw) + " update for " + st.Chip)
	}
	if st.Sealed() && !firmware.KnowsChipKey(data) {
		return "", firmware.ErrTooOldForSealed
	}
	if err := lockBoard(ctx, vm, b); err != nil {
		return "", err
	}
	_, built := firmware.AppDescription(data)
	err = b.dev.UpdateFirmware(data, func(done, total int) { report("Uploading signed firmware…", done, total) })
	if errors.Is(err, espcrypt.ErrNoUpdateReply) {
		b.dev.Close()
		report("Waiting for the board to restart…", 0, 0)
		err = cameBackWith(b.dev, built)
		if err == nil {
			return fmt.Sprintf("%s runs the update (built %s)", b.label(), built), nil
		}
		if !errors.Is(err, errOldFirmware) {
			return "", err
		}
	}
	if err != nil {
		// A hardened board only takes updates from its own firmware.
		if release && !remote(b) && !st.Hardened() {
			return "", errNeedsFlash{fw, err}
		}
		return "", err
	}
	return fmt.Sprintf("%s accepted the update (built %s) and restarts", b.label(), built), nil
}

var errOldFirmware = errors.New("the board came back with its old firmware; the update did not take")

func cameBackWith(d *espcrypt.Device, built string) error {
	clean := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		st, err := d.Status()
		if err != nil {
			d.Close()
			continue
		}
		if built == "" || clean(st.Built) == clean(built) {
			return nil
		}
		return errOldFirmware
	}
	return errors.New("the board did not come back after the update; unplug and reconnect it")
}

func chipInfo(port string, mode esp.ResetMode) (string, error) {
	p, mode, err := firmware.LeavePasskey(port, mode, nil)
	if err != nil {
		return "", err
	}
	l, err := firmware.Connect(p, mode, 0, nil)
	if err != nil {
		return "", err
	}
	defer l.Close()
	defer l.HardReset()
	yes := map[bool]string{true: "yes", false: "no"}
	s := fmt.Sprintf("Chip           %s\nMAC            %s\nFlash          %d MB (id %06X)\nSecure boot    %s\nFlash enc.     %s\nSecure DL      %s",
		l.Chip, l.MAC, l.FlashLen>>20, l.FlashID, yes[l.SecureBoot], yes[l.FlashEncrypted], yes[l.SecureDownload])
	if !l.SecurityInfoAvailable {
		s += "\n(security state unknown)"
	}
	return s, nil
}

// boardPorts are the serial ports that can have an ESP32 on them.
func boardPorts(ports []esp.PortInfo) []esp.PortInfo {
	var out []esp.PortInfo
	for _, p := range ports {
		if p.VID == "303A" || p.USBJTAG || p.Likely || p.Vault || p.Passkey {
			out = append(out, p)
		}
	}
	return out
}
