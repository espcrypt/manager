package espcrypt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.bug.st/serial"

	"espcrypt/internal/serialx"
)

const maxResponse = 1 << 20
const maxFirmwareImage = 16 << 20
const MaxKeyfileBytes = 4096

var requestID atomic.Uint64

type Device struct {
	Port string

	Link Dialer
	mu   sync.Mutex
	p    serial.Port
	sess *Session

	cacheMu sync.Mutex
	link    linkStats
	last    DeviceStatus
	lastAt  time.Time
	who     identity
	asking  atomic.Bool

	retired bool
	// Set when the board is unplugged, so a command still waiting for its
	// reply (an unlock can wait 95 s) stops at once instead of timing out.
	gone atomic.Bool

	// live is the session over the air in use now, so Retire can end a command
	// that waits on it.
	live  atomic.Pointer[Session]
	watch linkWatch
}

type identity struct{ serial, legacy string }

const (
	statusPatience = 700 * time.Millisecond
	pinFreshness   = 3 * time.Second
)

// Retire never waits: the command that may be running stops on its own once
// it sees the board is gone, and the port is closed after it.
func (d *Device) Retire() {
	d.gone.Store(true)
	if s := d.live.Load(); s != nil {
		go s.Close()
	}
	finish := func() {
		d.retired = true
		d.closeLocked()
		d.mu.Unlock()
	}
	if d.mu.TryLock() {
		finish()
		return
	}
	go func() { d.mu.Lock(); finish() }()
}

// lockWithin takes the device lock, but gives up after max: one stuck
// command must not hang every later one (status, unlock) for ever.
func (d *Device) lockWithin(max time.Duration) bool {
	for deadline := time.Now().Add(max); ; time.Sleep(10 * time.Millisecond) {
		if d.mu.TryLock() {
			return true
		}
		if d.gone.Load() || time.Now().After(deadline) {
			return false
		}
	}
}

type Dialer interface {
	Dial() (*Session, error)

	Transport() string

	Address() string
}

func (d *Device) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closeLocked()
}

// Closing a port of a board that hangs can block in the driver; it is not
// waited for longer than two seconds, so the device lock is always released.
func (d *Device) closeLocked() {
	p, sess := d.p, d.sess
	d.p, d.sess = nil, nil
	d.live.Store(nil)
	if p == nil && sess == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		if p != nil {
			_ = p.Close()
		}
		if sess != nil {
			_ = sess.Close()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func (d *Device) openLocked() (serial.Port, error) {
	if d.p != nil {
		return d.p, nil
	}

	p, err := serial.Open(d.Port, &serial.Mode{BaudRate: 115200, InitialStatusBits: &serial.ModemOutputBits{}})
	if err != nil {
		var pe *serial.PortError
		if errors.As(err, &pe) && pe.Code() == serial.PortBusy {
			return nil, fmt.Errorf("%s is in use by another program; close it (or the other ESP tool) and try again", d.Port)
		}
		return nil, fmt.Errorf("opening ESP32 serial port failed: %w", err)
	}
	d.p = p
	return p, nil
}

type errStalePort struct{ error }

type DeviceStatus struct {
	Chip           string `json:"chip"`
	Initialized    bool   `json:"initialized"`
	Unlocked       bool   `json:"unlocked"`
	Serial         string `json:"serial"`
	DeviceID       string `json:"deviceId"`
	SecureBoot     bool   `json:"secureBoot"`
	FlashEncrypted bool   `json:"flashEncrypted"`
	StorageReady   bool   `json:"storageReady"`
	// Reported from firmware 0.1.52 on.
	SecureDownload bool           `json:"secureDownload"`
	JTAGDisabled   bool           `json:"jtagDisabled"`
	ChipKey        *ChipKeyStatus `json:"chipKey,omitempty"`

	Passkey bool    `json:"passkey"`
	Storage Storage `json:"storage"`

	Rev        uint32 `json:"rev"`
	PasskeyRev uint32 `json:"passkeyRev"`
	// SlotRev counts changes to the codes and passwords (0.1.50+; else nil).
	SlotRev       *uint32 `json:"slotRev,omitempty"`
	PasswordStore bool    `json:"pwStore"`

	ContainerHash string `json:"containerHash"`

	Uptime      float64 `json:"uptime"`
	ResetReason string  `json:"resetReason"`

	Busy bool `json:"busy"`

	Version string `json:"version"`
	Built   string `json:"built"`

	Firmware  string `json:"firmware"`
	ClockSet  bool   `json:"clockSet"`
	LastCrash string `json:"lastCrash"`
	TOTP      bool   `json:"totp"`
	HeapFree  int    `json:"heapFree"`
	// KDF: what the last unlock used, "hardware" or "software" (0.1.68+).
	KDF string `json:"kdf"`
	// SSH is reported by firmware that has SSH keys built in (espcrypt lite
	// from 0.1.14 on); the full espcrypt firmware always has them.
	SSH bool `json:"ssh"`
	// RSAKeys: the firmware keeps RSA keys (0.1.54 on).
	RSAKeys bool `json:"rsaKeys"`
	// RSAExport: private RSA keys can be exported, after a BOOT press (0.1.55 on).
	RSAExport bool `json:"rsaExport"`
	// KeyTypes, Certificates, DangerConfirm: firmware 0.1.56 on.
	KeyTypes      []string `json:"keyTypes"`
	Certificates  bool     `json:"certificates"`
	DangerConfirm bool     `json:"dangerConfirm"`
	// Usage: the board keeps a usage log (0.1.58+); PasskeyRename: it can
	// rename passkeys.
	Usage         bool `json:"usage"`
	PasskeyRename bool `json:"passkeyRename"`
	// BoardOptions (0.1.62+): the passphrase and the BOOT confirmation can be
	// turned off; NoPassphrase and SkipConfirm say whether they are.
	BoardOptions bool `json:"boardOptions"`
	// FactoryReset: the board can erase everything on itself.
	FactoryReset bool `json:"factoryReset"`
	// Send: the board can receive files from others (0.1.78+; 0.1.77 made
	// another kind of key).
	Send bool `json:"send2"`
	// PSS: the board can sign ESP32 firmware (0.1.77+).
	PSS          bool `json:"pss"`
	NoPassphrase bool `json:"noPassphrase"`
	// ItemStore: the board keeps every item on its own (firmware 0.1.69 on)
	// and makes a backup itself, which it can only do unlocked.
	ItemStore bool `json:"itemStore"`
	// RecoveryUpdates: the board has one place for its firmware and a small
	// recovery that writes it, over USB (0.1.70+). Recovery: that is what
	// answers now, and there is no firmware or an update was asked for.
	RecoveryUpdates bool `json:"recoveryUpdates"`
	Recovery        bool `json:"recovery"`
	SkipConfirm     bool `json:"skipConfirm"`
	// SSHKeyTypes: the key types that can be SSH keys (0.1.59+); without it
	// only the original ECDSA P-256 SSH keys.
	SSHKeyTypes []string `json:"sshKeyTypes"`
	// Hardening: the firmware can turn on the chip key and secure boot itself.
	Hardening bool `json:"hardening"`

	Via   string       `json:"via"`
	Radio *RadioStatus `json:"radio,omitempty"`

	// Trigger is what the firmware did with the last BOOT pattern (0.1.17+).
	Trigger *TriggerStatus `json:"trigger,omitempty"`
}

// ChipKeyStatus is how the board keeps its secrets: "absent" (as before),
// "on" (sealed with a key only its chip can make), "partial" (some data
// could not be sealed yet), "fault" (the chip key cannot be used; the board
// then reads and replaces nothing sealed) or "unknown".
type ChipKeyStatus struct {
	State string `json:"state"`
	Note  string `json:"note,omitempty"`
	Plain int    `json:"plain"`
	Block *int   `json:"block,omitempty"`
}

// Sealed reports a board whose data is bound to its chip: its passphrase
// container only leaves it unlocked, it takes no older firmware, and it is
// never written over USB download mode by this app.
func (s DeviceStatus) Sealed() bool {
	if s.ChipKey == nil {
		return false
	}
	switch s.ChipKey.State {
	case "", "absent":
		// 255 is no key block: firmware from 0.1.70 on names it to keep app
		// versions before 0.0.102 from writing over its storage.
		return s.ChipKey.Block != nil && *s.ChipKey.Block != 255
	}
	return true
}

// LeavesUnlocked: what is on the board only leaves it while it is unlocked.
func (s DeviceStatus) LeavesUnlocked() bool { return s.ItemStore || s.Sealed() }

// Hardened reports a board with secure boot or a chip key.
func (s DeviceStatus) Hardened() bool { return s.SecureBoot || s.FlashEncrypted || s.Sealed() }

type TriggerStatus struct {
	Seq     int    `json:"seq"`
	Presses int    `json:"presses"`
	HoldMS  int    `json:"holdMs"`
	Result  string `json:"result"`
}

type RadioStatus struct {
	Supported        bool            `json:"supported"`
	Name             string          `json:"name"`
	Features         map[string]bool `json:"features"`
	SSID             string          `json:"ssid"`
	WiFiConnected    bool            `json:"wifiConnected"`
	IP               string          `json:"ip"`
	Port             int             `json:"port"`
	WiFiActive       bool            `json:"wifiActive"`
	PasskeySupported bool            `json:"passkeySupported"`
	RSSI             int             `json:"rssi"`
	TxPower          int             `json:"txPower"`

	SafeMode bool          `json:"safeMode"`
	TooWarm  bool          `json:"tooWarm"` // off until the chip has cooled down
	Clients  []RadioClient `json:"clients,omitempty"`
}

type RadioClient struct {
	KeyID string `json:"kid"`
	Label string `json:"label"`
}

func SupportedChip(chip string) bool {
	return chip == "ESP32-C3" || chip == "ESP32-C6" || chip == "ESP32-S3"
}

var ErrNoUpdateReply = errors.New("the board restarted before confirming the update")

type Storage struct {
	UsedEntries       int `json:"usedEntries"`
	FreeEntries       int `json:"freeEntries"`
	TotalEntries      int `json:"totalEntries"`
	EntryBytes        int `json:"entryBytes"`
	PartitionBytes    int `json:"partitionBytes"`
	ContainerBytes    int `json:"containerBytes"`
	MaxContainerBytes int `json:"maxContainerBytes"`
	MaxObjects        int `json:"maxObjects"`
	MaxObjectBytes    int `json:"maxObjectBytes"`
	Objects           int `json:"objects"`
	// Flash wear (firmware 0.1.56 on): pages taken into use since the
	// storage was made, the page size and the erases a sector stands.
	PagesUsed   int `json:"pagesUsed"`
	PageBytes   int `json:"pageBytes"`
	EraseCycles int `json:"eraseCycles"`
}

// Text says how full the storage is; keys, keyfiles, passwords and passkeys
// share it.
func (s Storage) Text() string {
	return fmt.Sprintf("%d of %d KB", (s.UsedEntries*32+512)/1024, s.TotalEntries*32/1024)
}

type DataObject struct {
	ID      int    `json:"id"`
	FID     string `json:"fid"`
	Label   string `json:"label"`
	App     string `json:"app"`
	Private bool   `json:"private"`
	Size    int    `json:"size"`
	Usage   Usage  `json:"usage"`
}

type PinStatus struct {
	Verified       bool   `json:"verified"`
	Retries        int    `json:"retries"`
	Blocked        bool   `json:"blocked"`
	NotInitialized bool   `json:"notInitialized"`
	Text           string `json:"text"`
}

type request struct {
	ID      uint64 `json:"id"`
	Command string `json:"command"`
	PIN     string `json:"pin,omitempty"`
	NewPIN  string `json:"newPin,omitempty"`
	IDValue int    `json:"objectId,omitempty"`
	Label   string `json:"label,omitempty"`
	App     string `json:"app,omitempty"`
	Private bool   `json:"private,omitempty"`
	Size    int    `json:"size,omitempty"`
	Data    string `json:"data,omitempty"`
	Offset  *int   `json:"offset,omitempty"`
	Rev     uint32 `json:"rev,omitempty"`
	Time    uint64 `json:"time,omitempty"`
	Peek    bool   `json:"peek,omitempty"`
}

type response struct {
	ID     uint64          `json:"id"`
	OK     bool            `json:"ok"`
	Error  string          `json:"error"`
	Result json.RawMessage `json:"result"`
}

func (d *Device) call(q request, dst any) (err error) {
	if !d.lockWithin(replyTimeout(q.Command) + 15*time.Second) {
		if d.gone.Load() {
			return errors.New("the espvault was unplugged")
		}
		return errors.New("the espvault is still busy with an earlier command and does not answer; unplug it and plug it back in")
	}
	defer d.mu.Unlock()
	if q.Command == "status" {
		started := time.Now()
		defer func() { d.link.add(time.Since(started), err) }()
	}
	defer func() {
		if err != nil && strings.HasPrefix(err.Error(), "VAULT_LOCKED") {
			d.cacheMu.Lock()
			d.last.Unlocked = false
			d.cacheMu.Unlock()
		}
	}()
	q.ID = requestID.Add(1)
	if d.retired || d.gone.Load() {
		return errors.New("this ESP32 connection was closed")
	}
	if d.Link != nil {
		return d.callRemoteLocked(q, dst)
	}
	if strings.TrimSpace(d.Port) == "" {
		return errors.New("choose an ESP32 serial port")
	}
	for attempt := 0; ; attempt++ {
		p, err := d.openLocked()
		if err != nil {
			return err
		}
		err = exchange(p, q, dst, &d.gone)
		if err == nil {
			return nil
		}
		var stale errStalePort
		var devErr deviceError
		if errors.As(err, &devErr) {
			return devErr.error
		}
		d.closeLocked()
		if errors.As(err, &stale) && attempt == 0 {
			continue
		}
		if errors.As(err, &stale) {
			return stale.error
		}
		return err
	}
}

type deviceError struct{ error }

var errWriteTimeout = errors.New("the board does not read its serial port (is espcrypt firmware running?)")

func writeWithTimeout(p serial.Port, b []byte, timeout time.Duration) error {
	if err := serialx.Write(p, b, timeout); err != nil {
		if errors.Is(err, serialx.ErrWriteTimeout) {
			return errWriteTimeout
		}
		return err
	}
	return nil
}

func exchange(p serial.Port, q request, dst any, gone *atomic.Bool) error {
	wire, err := json.Marshal(q)
	if err != nil {
		return deviceError{err}
	}
	wire = append(wire, '\n')
	writeLimit := 10 * time.Second
	if q.Command == "status" {
		writeLimit = 2 * time.Second
	}
	if err := writeWithTimeout(p, wire, writeLimit); err != nil {
		if errors.Is(err, errWriteTimeout) {
			return err
		}
		return errStalePort{fmt.Errorf("sending command to ESP32 failed: %w", err)}
	}
	_ = p.SetReadTimeout(100 * time.Millisecond)
	deadline := time.Now().Add(replyTimeout(q.Command))
	buffer := make([]byte, 4096)
	var pending []byte
	for time.Now().Before(deadline) {
		if gone != nil && gone.Load() {
			return errors.New("the espvault was unplugged")
		}
		n, err := p.Read(buffer)
		if n > 0 {
			pending = append(pending, buffer[:n]...)
		}
		for {
			end := bytes.IndexByte(pending, '\n')
			if end < 0 {
				break
			}
			line := bytes.TrimSpace(pending[:end])
			pending = pending[end+1:]
			if len(line) > maxResponse {
				return errors.New("espcrypt response is too large")
			}
			if done, err := matchResponse(line, q, dst); done {
				return err
			}
		}
		if len(pending) > maxResponse {
			return errors.New("espcrypt response is too large")
		}
		if err != nil {
			if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
				continue
			}

			return fmt.Errorf("reading ESP32 response failed: %w", err)
		}
		if n == 0 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	return errors.New("ESP32 did not respond; check that espcrypt firmware is running")
}

func replyTimeout(command string) time.Duration {
	switch command {
	case "status":
		return 3 * time.Second
	case "passkey_reset", "radio_pair", "radio_set":
		return 40 * time.Second
	case "passphrase_mode":
		// A BOOT press, then re-encrypting with the new passphrase.
		return 3 * time.Minute
	case "chip_key_burn", "secure_boot_end", "danger_confirm", "rsa_export", "confirm_mode", "factory_reset":
		// Waits up to 30 s for a BOOT press, then burns or writes.
		return 90 * time.Second
	case "unlock", "change_pin", "setup_pin":
		return 95 * time.Second
	case "rsa_generate":
		// A 4096-bit key can take a few minutes on the slower chips.
		return 6 * time.Minute
	}

	return 45 * time.Second
}

func remoteReplyTimeout(command string) time.Duration {
	if command == "status" {
		return 15 * time.Second
	}
	return replyTimeout(command)
}

func matchResponse(line []byte, q request, dst any) (bool, error) {
	var r response
	if json.Unmarshal(line, &r) != nil || r.ID != q.ID {
		return false, nil
	}
	if !r.OK {
		if r.Error == "" {
			r.Error = "device rejected the command"
		}
		if r.Error == "locked" {
			r.Error = "VAULT_LOCKED: unlock your espvault with its PIN"
		}
		return true, deviceError{errors.New(r.Error)}
	}
	if dst != nil && len(r.Result) > 0 && string(r.Result) != "null" {
		if err := json.Unmarshal(r.Result, dst); err != nil {
			return true, deviceError{err}
		}
	}
	return true, nil
}

func (d *Device) callRemoteLocked(q request, dst any) error {
	for attempt := 0; ; attempt++ {
		if d.gone.Load() {
			return errors.New("the espvault is no longer connected")
		}
		fresh := false
		if d.sess == nil {
			s, err := d.Link.Dial()
			if err != nil {
				return err
			}
			d.sess, fresh = s, true
			d.live.Store(s)
		}
		wire, err := json.Marshal(q)
		if err != nil {
			return deviceError{err}
		}
		if err := d.sess.WriteLine(wire); err != nil {
			d.closeLocked()
			if attempt == 0 && !fresh {
				continue
			}
			return fmt.Errorf("sending command over %s failed: %w", d.Link.Transport(), err)
		}
		sentAt := time.Now()
		deadline := sentAt.Add(remoteReplyTimeout(q.Command))
		retry := false
		for {
			left := time.Until(deadline)
			if left <= 0 {
				d.closeLocked()
				return errors.New("ESP32 did not respond over " + d.Link.Transport())
			}
			line, err := d.sess.ReadLine(left)
			if err != nil {
				d.closeLocked()
				// The espvault ends a Wi-Fi session that was quiet for long; the
				// write into it still "succeeds" and the close shows right after.
				// Nothing was read on its side, so send the command once more on
				// a new session.
				if attempt == 0 && !fresh && time.Since(sentAt) < 2*time.Second {
					retry = true
					break
				}
				return fmt.Errorf("reading ESP32 response over %s failed: %w", d.Link.Transport(), err)
			}
			d.watch.alive()
			if len(line) > maxResponse {
				return errors.New("espcrypt response is too large")
			}
			if done, err := matchResponse(line, q, dst); done {
				return err
			}
		}
		if !retry {
			return nil
		}
	}
}

func (d *Device) Transport() string {
	if d.Link != nil {
		return d.Link.Transport()
	}
	return "usb"
}

func (d *Device) Status() (DeviceStatus, error) {
	var st DeviceStatus
	err := d.call(request{Command: "status"}, &st)
	if err == nil && (st.TOTP || st.Usage) && !st.ClockSet {
		if d.call(request{Command: "set_time", Time: uint64(time.Now().Unix())}, nil) == nil {
			st.ClockSet = true
		}
	}
	if err == nil {
		d.cacheMu.Lock()
		d.last, d.lastAt, d.who = st, time.Now(), identityOf(st)
		d.cacheMu.Unlock()
	}
	return st, err
}

func (d *Device) CachedStatus(maxAge time.Duration) (DeviceStatus, error) {
	d.cacheMu.Lock()
	st, at := d.last, d.lastAt
	d.cacheMu.Unlock()
	age := time.Since(at)
	if !at.IsZero() && age < maxAge {
		return st, nil
	}
	if at.IsZero() {
		return d.Status()
	}
	// Busy with another command (an unlock takes a while on an ESP32-C3):
	// what the board last said, rather than wait for it and give up.
	if !d.mu.TryLock() {
		return st, nil
	}
	d.mu.Unlock()
	if !d.asking.CompareAndSwap(false, true) {
		return st, nil
	}
	type answer struct {
		st  DeviceStatus
		err error
	}
	got := make(chan answer, 1)
	go func() {
		defer d.asking.Store(false)
		st, err := d.Status()
		got <- answer{st, err}
	}()
	select {
	case a := <-got:
		return a.st, a.err
	case <-time.After(statusPatience):
		return st, nil
	}
}

// The last status the board gave, if it is no older than maxAge.
func (d *Device) LastStatus(maxAge time.Duration) (DeviceStatus, bool) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	return d.last, !d.lastAt.IsZero() && time.Since(d.lastAt) < maxAge
}

func (d *Device) LastStatusAt() time.Time {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	return d.lastAt
}

func (d *Device) setCachedUnlocked(v bool) {
	d.cacheMu.Lock()
	if !d.lastAt.IsZero() {
		d.last.Unlocked = v
	}
	d.cacheMu.Unlock()
}

func (d *Device) forgetStatus() {
	d.cacheMu.Lock()
	d.lastAt = time.Time{}
	d.cacheMu.Unlock()
}

func identityOf(st DeviceStatus) identity {
	var who identity
	if st.Serial != "" {
		who.legacy = st.Chip + " " + st.Serial
	}
	switch {
	case st.DeviceID != "":
		who.serial = st.Chip + " " + st.DeviceID
	case st.Serial != "":
		who.serial = who.legacy
	}
	return who
}

func (d *Device) identity() identity {
	d.cacheMu.Lock()
	who := d.who
	d.cacheMu.Unlock()
	if who.serial != "" {
		return who
	}
	st, err := d.Status()
	if err != nil {
		return identity{}
	}
	return identityOf(st)
}

func (d *Device) Serial() string {
	if who := d.identity(); who.serial != "" {
		return who.serial
	}
	return "ESP32"
}

func (d *Device) LegacySerial() string { return d.identity().legacy }

func (d *Device) PinStatus() PinStatus {
	st, err := d.Status()
	return PinStatusFrom(st, err)
}

func PinStatusFrom(st DeviceStatus, err error) PinStatus {
	if err != nil {
		return PinStatus{Retries: -1, Text: "Not responding"}
	}
	if !st.StorageReady {
		return PinStatus{Retries: -1, NotInitialized: true, Text: "Vault storage not initialized"}
	}
	if !st.Initialized {
		return PinStatus{Retries: -1, NotInitialized: true, Text: "Passphrase not set"}
	}
	if st.Unlocked {
		return PinStatus{Retries: -1, Verified: true, Text: "Unlocked"}
	}
	return PinStatus{Retries: -1, Text: "Locked"}
}

func (d *Device) PinVerified() bool {
	st, err := d.CachedStatus(pinFreshness)
	return PinStatusFrom(st, err).Verified
}

func (d *Device) InitializeStorage() error {
	return d.call(request{Command: "init_storage"}, nil)
}

func (d *Device) SetupPIN(pin string) error {
	defer d.forgetStatus()
	return d.call(request{Command: "setup_pin", PIN: pin}, nil)
}

func (d *Device) Unlock(pin string) error {
	err := d.call(request{Command: "unlock", PIN: pin}, nil)
	if err == nil {
		d.setCachedUnlocked(true)
	}
	return err
}

func (d *Device) Lock() error {
	err := d.call(request{Command: "lock"}, nil)
	if err == nil {
		d.setCachedUnlocked(false)
	}
	return err
}

func (d *Device) ChangePIN(oldPIN, newPIN string) error {
	return d.call(request{Command: "change_pin", PIN: oldPIN, NewPIN: newPIN}, nil)
}

// StartRecovery restarts the board into its recovery, which then waits for an
// update over USB.
func (d *Device) StartRecovery() error { return d.call(request{Command: "recovery"}, nil) }

func (d *Device) UpdateFirmware(image []byte, progress func(done, total int)) error {
	if len(image) < 32 {
		return errors.New("firmware image is empty or invalid")
	}
	if len(image) > maxFirmwareImage {
		return errors.New("firmware image is too large")
	}
	if err := d.call(request{Command: "ota_begin", Size: len(image)}, nil); err != nil {
		return err
	}
	completed := false
	defer func() {
		if !completed {
			_ = d.call(request{Command: "ota_abort"}, nil)
		}
	}()
	const chunkSize = 4096
	for offset := 0; offset < len(image); offset += chunkSize {
		end := offset + chunkSize
		if end > len(image) {
			end = len(image)
		}
		if err := d.call(request{Command: "ota_write", Data: base64.StdEncoding.EncodeToString(image[offset:end])}, nil); err != nil {
			return err
		}
		if progress != nil {
			progress(end, len(image))
		}
	}
	if err := d.call(request{Command: "ota_end"}, nil); err != nil {

		msg := err.Error()
		transport := false
		for _, t := range []string{"reading ESP32 response", "sending command", "did not respond", "opening ESP32", "in use", "board does not read"} {
			transport = transport || strings.Contains(msg, t)
		}
		if !transport {
			return err
		}
		completed = true
		return ErrNoUpdateReply
	}
	completed = true
	return nil
}

func (d *Device) NewKeyfileBytes(size int) ([]byte, error) {
	var out struct {
		Data string `json:"data"`
	}
	if err := d.call(request{Command: "random", Size: size}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data)
}

// listAll reads a list in the parts the board sends it in. Firmware before
// 0.1.69 sends all of it at once.
func (d *Device) listAll(command string, part func(json.RawMessage) error) error {
	for from := 0; ; {
		var raw json.RawMessage
		if err := d.call(request{Command: command, Offset: &from}, &raw); err != nil {
			return err
		}
		if err := part(raw); err != nil {
			return err
		}
		var more struct {
			Next int `json:"next"`
		}
		if err := json.Unmarshal(raw, &more); err != nil {
			return err
		}
		if more.Next <= from {
			return nil
		}
		from = more.Next
	}
}

func (d *Device) ListDataObjects() ([]*DataObject, error) {
	objects := []*DataObject{}
	err := d.listAll("list", func(raw json.RawMessage) error {
		var out struct {
			Objects []struct {
				DataObject
				Usage
			} `json:"objects"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return err
		}
		for _, o := range out.Objects {
			obj := o.DataObject
			obj.Usage = o.Usage
			objects = append(objects, &obj)
		}
		return nil
	})
	return objects, err
}

func (d *Device) CreateDataObject(label, app string, private bool, content []byte) (int, error) {
	var out struct {
		ID int `json:"id"`
	}
	err := d.call(request{Command: "create", Label: label, App: app, Private: private,
		Data: base64.StdEncoding.EncodeToString(content)}, &out)
	return out.ID, err
}

func (d *Device) ReadDataObject(id int) ([]byte, error) {
	var out struct {
		Data string `json:"data"`
	}
	if err := d.call(request{Command: "read", IDValue: id}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data)
}

// SlotEntry is one slot in the firmware's slot store (espcrypt 0.1.17+), kept
// outside the passphrase vault so BOOT types it without unlocking.
type SlotEntry struct {
	ID    int    `json:"id"`
	Label string `json:"label"`
	Data  string `json:"data"`
}

// ErrNoSlotStore is returned by firmware without the slot store.
var ErrNoSlotStore = errors.New("this firmware keeps slots in the passphrase vault")

func slotStoreErr(err error) error {
	if err != nil && strings.Contains(err.Error(), "unknown command") {
		return ErrNoSlotStore
	}
	return err
}

func (d *Device) ListSlots() ([]SlotEntry, error) {
	var out struct {
		Slots []SlotEntry `json:"slots"`
	}
	err := d.call(request{Command: "slot_list"}, &out)
	return out.Slots, slotStoreErr(err)
}

// WriteSlot stores a slot; id 0 adds a new one, another id replaces that slot.
func (d *Device) WriteSlot(id int, label string, content []byte) (int, error) {
	var out struct {
		ID int `json:"id"`
	}
	err := d.call(request{Command: "slot_write", IDValue: id, Label: label,
		Data: base64.StdEncoding.EncodeToString(content)}, &out)
	return out.ID, slotStoreErr(err)
}

func (d *Device) DeleteSlot(id int) error {
	return slotStoreErr(d.call(request{Command: "slot_delete", IDValue: id}, nil))
}

func (d *Device) DeleteDataObject(id int) error {
	return d.call(request{Command: "delete", IDValue: id}, nil)
}

func (d *Device) RenameDataObject(id int, label string) error {
	return d.call(request{Command: "rename", IDValue: id, Label: label}, nil)
}

func (d *Device) Command(command, label, data, pin, newPIN string, dst any) error {
	return d.call(request{Command: command, Label: label, Data: data, PIN: pin, NewPIN: newPIN}, dst)
}

type Backup struct {
	Container  []byte `json:"container"`
	Rev        uint32 `json:"rev"`
	Passkeys   string `json:"passkeys,omitempty"`
	PasskeyRev uint32 `json:"passkeyRev,omitempty"`
}

func (d *Device) ExportContainer() ([]byte, uint32, error) {
	var out []byte
	var rev uint32
	for off := 0; ; {
		var chunk struct {
			Data   string `json:"data"`
			Offset int    `json:"offset"`
			Total  int    `json:"total"`
			Rev    uint32 `json:"rev"`
		}
		o := off
		if err := d.call(request{Command: "backup_export", Offset: &o}, &chunk); err != nil {
			return nil, 0, err
		}
		b, err := base64.StdEncoding.DecodeString(chunk.Data)
		if err != nil || chunk.Offset != off || (len(b) == 0 && off < chunk.Total) {
			return nil, 0, errors.New("invalid backup data from the espvault")
		}
		out = append(out, b...)
		off += len(b)
		rev = chunk.Rev
		if off >= chunk.Total {
			return out, rev, nil
		}
	}
}

func (d *Device) ImportContainer(data []byte, rev uint32) error {
	// The board locks itself unless the imported data opens with the key it
	// already had, and its passphrase state can change: ask again next time.
	defer d.forgetStatus()
	if err := d.call(request{Command: "backup_import_begin", Size: len(data), Rev: rev}, nil); err != nil {
		return err
	}
	const chunk = 6144
	for off := 0; off < len(data); off += chunk {
		end := off + chunk
		if end > len(data) {
			end = len(data)
		}
		o := off
		if err := d.call(request{Command: "backup_import_write", Offset: &o, Data: base64.StdEncoding.EncodeToString(data[off:end])}, nil); err != nil {
			return err
		}
	}
	return d.call(request{Command: "backup_import_end"}, nil)
}

func (d *Device) ExportPasskeys() (string, uint32, error) {
	var out struct {
		Data string `json:"data"`
		Rev  uint32 `json:"rev"`
	}
	if err := d.call(request{Command: "passkey_export"}, &out); err != nil {
		return "", 0, err
	}
	return out.Data, out.Rev, nil
}

// The slots (one-time codes and passwords), sealed by the espvault with the
// key of its passphrase container: only a board holding that container opens
// them. Needs espcrypt on an ESP32-S3 and an unlocked board.
func (d *Device) ExportSlots() (string, int, error) {
	var out struct {
		Data  string `json:"data"`
		Count int    `json:"count"`
	}
	if err := d.call(request{Command: "slot_export"}, &out); err != nil {
		return "", 0, err
	}
	return out.Data, out.Count, nil
}

func (d *Device) ImportSlots(data string) error {
	return d.call(request{Command: "slot_import", Data: data}, nil)
}

func (d *Device) ImportPasskeys(data string) error {
	defer d.forgetStatus()
	return d.call(request{Command: "passkey_import", Data: data}, nil)
}

// linkStats keeps the round trips of the last status calls, for the
// connection quality on the health overview.
type linkStats struct {
	mu    sync.Mutex
	times []time.Duration
	fails int
	calls int
}

func (l *linkStats) add(d time.Duration, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	if err != nil {
		l.fails++
		return
	}
	l.times = append(l.times, d)
	if len(l.times) > 12 {
		l.times = l.times[1:]
	}
}

// LinkQuality: the average and slowest round trip of the recent status
// calls, and how many of all status calls failed.
func (d *Device) LinkQuality() (avg, worst time.Duration, fails, calls int) {
	d.link.mu.Lock()
	defer d.link.mu.Unlock()
	for _, t := range d.link.times {
		avg += t
		worst = max(worst, t)
	}
	if n := len(d.link.times); n > 0 {
		avg /= time.Duration(n)
	}
	return avg, worst, d.link.fails, d.link.calls
}

var ErrNoPasswordStore = errors.New("update the firmware of this espvault to keep passwords on it")

func passwordStoreErr(err error) error {
	if err != nil && strings.Contains(err.Error(), "unknown command") {
		return ErrNoPasswordStore
	}
	return err
}

func (d *Device) PasswordStoreRead() ([]byte, uint32, error) {
	var out []byte
	var rev uint32
	for off := 0; ; {
		var chunk struct {
			Data   string `json:"data"`
			Offset int    `json:"offset"`
			Total  int    `json:"total"`
			Rev    uint32 `json:"rev"`
		}
		o := off
		if err := d.call(request{Command: "pw_read", Offset: &o}, &chunk); err != nil {
			return nil, 0, passwordStoreErr(err)
		}
		b, err := base64.StdEncoding.DecodeString(chunk.Data)
		if err != nil || chunk.Offset != off || (len(b) == 0 && off < chunk.Total) {
			return nil, 0, errors.New("invalid password data from the espvault")
		}
		out = append(out, b...)
		off += len(b)
		rev = chunk.Rev
		if off >= chunk.Total {
			return out, rev, nil
		}
	}
}

func (d *Device) PasswordStoreWrite(data []byte) error {
	defer d.forgetStatus()
	if err := d.call(request{Command: "pw_write_begin", Size: len(data)}, nil); err != nil {
		return passwordStoreErr(err)
	}
	const chunk = 6144
	for off := 0; off < len(data); off += chunk {
		end := off + chunk
		if end > len(data) {
			end = len(data)
		}
		o := off
		if err := d.call(request{Command: "pw_write", Offset: &o, Data: base64.StdEncoding.EncodeToString(data[off:end])}, nil); err != nil {
			return err
		}
	}
	return d.call(request{Command: "pw_write_end"}, nil)
}

const passwordChunk = 6144

func (d *Device) ExportPasswords() (string, int, error) {
	var parts []string
	total := 0
	for off := 0; ; off += passwordChunk {
		var chunk struct {
			Data  string `json:"data"`
			Total int    `json:"total"`
		}
		o := off
		if err := d.call(request{Command: "pw_read", Label: "wrap", Offset: &o}, &chunk); err != nil {
			return "", 0, passwordStoreErr(err)
		}
		if chunk.Total == 0 {
			return "", 0, nil
		}
		parts = append(parts, chunk.Data)
		total = chunk.Total
		if off+passwordChunk >= total {
			return strings.Join(parts, ","), total, nil
		}
	}
}

func (d *Device) ImportPasswords(joined string, total int) error {
	defer d.forgetStatus()
	if err := d.call(request{Command: "pw_write_begin", Size: total}, nil); err != nil {
		return passwordStoreErr(err)
	}
	for i, part := range strings.Split(joined, ",") {
		o := i * passwordChunk
		if err := d.call(request{Command: "pw_write", Label: "wrap", Offset: &o, Data: part}, nil); err != nil {
			return err
		}
	}
	return d.call(request{Command: "pw_write_end"}, nil)
}
