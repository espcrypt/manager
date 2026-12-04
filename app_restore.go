package main

// Restoring a backup file, in three steps:
//
//  1. OpenBackup: pick the file; only its outline is shown.
//  2. DecryptBackup: the passphrase that was in use when the backup was made
//     opens it here, in the app. The entries (keyfiles, SSH keys, …) are listed
//     with their sizes, together with how much the chosen espvault can hold.
//  3. RestoreBackup: the chosen entries go to the espvault. All of them: the
//     backup is written as it is. A part: the app seals that part again with
//     the same passphrase (same salt, so the same key), and the board gets a
//     container that opens with it, like a full restore.
//
// The backup file itself stays as it is: sealed by the espvault with the key of
// the passphrase (PBKDF2-HMAC-SHA256, 200 000 rounds, AES-256-GCM). The
// decrypted entries are only held in memory until the restore is done or
// cancelled, and wiped then.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/pbkdf2"
)

const (
	containerSalt   = 16
	containerNonce  = 12
	containerHeader = containerSalt + containerNonce + 4
	containerTag    = 16
	containerRounds = 200_000
	// The firmware refuses a backup that does not fit three times in its free
	// memory with 16 KB to spare; a little more is kept free here, as the free
	// memory moves (Wi-Fi).
	heapMargin = 20 * 1024
)

type BackupOutline struct {
	Created     string `json:"created"`
	Chip        string `json:"chip"`
	DeviceID    string `json:"deviceId"`
	Bytes       int    `json:"bytes"`
	Passkeys    bool   `json:"passkeys"`
	Slots       int    `json:"slots"`
	FileName    string `json:"fileName"`
	Decrypted   bool   `json:"decrypted"`
	EntryCount  int    `json:"entryCount"`
	ContentSize int    `json:"contentSize"`
}

type BackupEntry struct {
	Index int    `json:"index"`
	Kind  string `json:"kind"` // keyfile, ssh, slot, other
	Label string `json:"label"`
	Bytes int    `json:"bytes"`
}

// What the chosen espvault can take: container bytes and entries.
type RestoreBudget struct {
	Bytes      int    `json:"bytes"`
	MaxEntries int    `json:"maxEntries"`
	Passkeys   bool   `json:"passkeys"`
	Slots      bool   `json:"slots"`
	Chip       string `json:"chip"`
	Reason     string `json:"reason"`
}

var openBackup = struct {
	sync.Mutex
	file    *backupFile
	sealed  []byte
	name    string
	key     []byte
	entries []json.RawMessage
}{}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func clearOpenBackup() {
	openBackup.Lock()
	defer openBackup.Unlock()
	wipe(openBackup.key)
	for _, e := range openBackup.entries {
		wipe(e)
	}
	openBackup.file, openBackup.sealed, openBackup.name, openBackup.key, openBackup.entries = nil, nil, "", nil, nil
}

// CloseBackup forgets the opened backup and wipes what was decrypted.
func (a *App) CloseBackup() { clearOpenBackup() }

func (a *App) OpenBackup() (BackupOutline, error) {
	path, raw, err := a.openFile("Restore espvault backup", runtime.FileFilter{DisplayName: "espvault backup (*.espcrypt, *.espvault)", Pattern: "*.espcrypt;*.espvault"})
	if err != nil {
		return BackupOutline{}, err
	}
	var f backupFile
	if json.Unmarshal(raw, &f) != nil || f.Format != "espcrypt-backup" || f.Container == "" {
		return BackupOutline{}, errors.New("this is not an espvault backup file")
	}
	sealed, err := base64.StdEncoding.DecodeString(f.Container)
	if err != nil || len(sealed) < containerHeader+containerTag {
		return BackupOutline{}, errors.New("the backup file is damaged")
	}
	clearOpenBackup()
	openBackup.Lock()
	openBackup.file, openBackup.sealed = &f, sealed
	openBackup.name = path[strings.LastIndexAny(path, `\/`)+1:]
	openBackup.Unlock()
	return BackupOutline{Created: f.Created, Chip: f.Chip, DeviceID: f.DeviceID, Bytes: len(sealed),
		Passkeys: f.Passkeys != "", Slots: f.SlotCount, FileName: openBackup.name}, nil
}

func containerKey(pass string, salt []byte) []byte {
	return pbkdf2.Key([]byte(pass), salt, containerRounds, 32, sha256.New)
}

func openSealed(sealed, key []byte) ([]byte, error) {
	n := int(binary.LittleEndian.Uint32(sealed[28:32]))
	if n == 0 || containerHeader+n+containerTag != len(sealed) {
		return nil, errors.New("the backup file is damaged")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, sealed[containerSalt:containerSalt+containerNonce], sealed[containerHeader:], nil)
	if err != nil {
		return nil, errors.New("wrong passphrase: use the one that was in use when the backup was made")
	}
	return plain, nil
}

func sealContainer(plain, salt, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, containerNonce)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, containerHeader+len(plain)+containerTag)
	out = append(out, salt[:containerSalt]...)
	out = append(out, nonce...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(plain)))
	return gcm.Seal(out, nonce, plain, nil), nil
}

func describeEntry(raw json.RawMessage) (kind, label string) {
	var e struct {
		Kind    string `json:"kind"`
		App     string `json:"app"`
		Label   string `json:"label"`
		Comment string `json:"comment"`
		ID      int    `json:"id"`
	}
	_ = json.Unmarshal(raw, &e)
	label = e.Label
	if label == "" {
		label = e.Comment
	}
	switch {
	case e.Kind == "ssh":
		kind = "ssh"
	case strings.EqualFold(e.App, "TOTP"):
		kind = "slot"
	case e.Kind == "" && e.ID > 0:
		kind = "keyfile"
	default:
		kind = "other"
	}
	if label == "" {
		label = fmt.Sprintf("Entry %d", e.ID)
	}
	return kind, label
}

// DecryptBackup opens the backup with its passphrase and lists what is in it.
func (a *App) DecryptBackup(pass string) ([]BackupEntry, error) {
	openBackup.Lock()
	sealed := openBackup.sealed
	openBackup.Unlock()
	if sealed == nil {
		return nil, errors.New("choose the backup file first")
	}
	key := containerKey(pass, sealed[:containerSalt])
	plain, err := openSealed(sealed, key)
	if err != nil {
		wipe(key)
		return nil, err
	}
	var entries []json.RawMessage
	err = json.Unmarshal(plain, &entries)
	wipe(plain)
	if err != nil {
		wipe(key)
		return nil, errors.New("the backup opened, but its contents are not readable")
	}
	out := make([]BackupEntry, len(entries))
	for i, e := range entries {
		kind, label := describeEntry(e)
		out[i] = BackupEntry{Index: i, Kind: kind, Label: label, Bytes: len(e) + 1}
	}
	openBackup.Lock()
	wipe(openBackup.key)
	openBackup.key, openBackup.entries = key, entries
	openBackup.Unlock()
	return out, nil
}

// GetRestoreBudget says how much of a backup the espvault can take: room in its
// container and the memory to open it (an ESP32-C3 has much less than an S3).
func (a *App) GetRestoreBudget(deviceID string) (RestoreBudget, error) {
	e := a.vaultEntry(deviceID)
	if e == nil {
		return RestoreBudget{}, errors.New("connect the espvault you want to restore to")
	}
	st, err := e.Device.Status()
	if err != nil {
		return RestoreBudget{}, err
	}
	b := RestoreBudget{Bytes: st.Storage.MaxContainerBytes, MaxEntries: st.Storage.MaxObjects, Passkeys: st.Passkey, Slots: st.TOTP, Chip: st.Chip}
	if b.Bytes <= 0 {
		b.Bytes = 96 * 1024
	}
	if b.MaxEntries <= 0 {
		b.MaxEntries = 16
	}
	if st.HeapFree > 0 {
		// The memory the board has free now also holds what is on it now
		// while it is unlocked; that goes when the backup replaces it.
		free := st.HeapFree
		if st.Unlocked {
			free += st.Storage.ContainerBytes
		}
		if mem := (free - heapMargin) / 3; mem < b.Bytes {
			b.Bytes = max(mem, 0)
			b.Reason = "memory"
		}
	}
	return b, nil
}

type RestoreChoice struct {
	DeviceID string `json:"deviceId"`
	Entries  []int  `json:"entries"`
	Passkeys bool   `json:"passkeys"`
	Slots    bool   `json:"slots"`
	Pass     string `json:"pass"`
}

// RestoreBackup puts the chosen part of the opened backup on the espvault and
// unlocks it with the backup's passphrase.
func (a *App) RestoreBackup(c RestoreChoice) (string, error) {
	e := a.vaultEntry(c.DeviceID)
	if e == nil {
		return "", errors.New("connect the espvault you want to restore to")
	}
	openBackup.Lock()
	f, sealed, key, entries := openBackup.file, openBackup.sealed, openBackup.key, openBackup.entries
	openBackup.Unlock()
	if f == nil || key == nil {
		return "", errors.New("open the backup with its passphrase first")
	}
	if len(c.Entries) == 0 {
		return "", errors.New("choose at least one entry to restore")
	}
	budget, err := a.GetRestoreBudget(c.DeviceID)
	if err != nil {
		return "", err
	}
	if len(c.Entries) > budget.MaxEntries {
		return "", fmt.Errorf("this espvault holds at most %d entries", budget.MaxEntries)
	}

	// The whole backup goes as it is; a part is sealed again with the same key.
	blob := sealed
	if len(c.Entries) != len(entries) {
		seen := map[int]bool{}
		part := make([]json.RawMessage, 0, len(c.Entries))
		for _, i := range c.Entries {
			if i < 0 || i >= len(entries) || seen[i] {
				return "", errors.New("the chosen entries do not match the backup")
			}
			seen[i] = true
			part = append(part, entries[i])
		}
		plain, err := json.Marshal(part)
		if err != nil {
			return "", err
		}
		blob, err = sealContainer(plain, sealed[:containerSalt], key)
		wipe(plain)
		if err != nil {
			return "", err
		}
	}
	if len(blob) > budget.Bytes {
		return "", fmt.Errorf("this selection takes %s; this espvault has room for %s", kib(len(blob)), kib(budget.Bytes))
	}

	st, err := e.Device.Status()
	if err != nil {
		return "", err
	}
	if !st.StorageReady {
		if err := e.Device.InitializeStorage(); err != nil {
			return "", err
		}
	}
	if _, err := a.vm.LockForDevice(a.ctxOrBg(), e.Info.serialKey()); err != nil {
		return "", err
	}
	if err := a.LockAllVaults(); err != nil {
		return "", err
	}
	if err := e.Device.ImportContainer(blob, f.Rev+1); err != nil {
		return "", err
	}
	// From here the board holds the backup's passphrase; a remembered one is
	// from before and must not be tried.
	a.forgetPIN(e.Info.Serial)
	a.logf("info", "[Backup] Backup from %s (%s), %d of %d entries, restored to %s", f.Created, f.Chip, len(c.Entries), len(entries), e.Info.Label)

	msg := fmt.Sprintf("Restored %d of %d entries.", len(c.Entries), len(entries))
	if err := a.unlockDevice(e, c.Pass); err != nil {
		msg += " Unlock the espvault with the backup's passphrase to use them."
	} else {
		a.rememberPIN(e.Info.Serial, c.Pass)
		msg += " The espvault is unlocked with the backup's passphrase."
	}

	mirrorMu.Lock()
	if c.Passkeys && f.Passkeys != "" && st.Passkey {
		pendingPasskeyRestore[e.Info.ID] = f.Passkeys
		msg += " The passkeys are put back now."
	}
	if c.Slots && f.Slots != "" && st.TOTP {
		pendingSlotRestore[e.Info.ID] = f.Slots
		msg += " The slots are put back now."
	}
	mirrorMu.Unlock()
	go a.restorePendingPasskeys()

	clearOpenBackup()
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	runtime.EventsEmit(a.ctx, "device:changed", true)
	return msg, nil
}

func kib(n int) string { return fmt.Sprintf("%.1f KB", float64(n)/1024) }

