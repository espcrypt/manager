// Package backup is the espvault backup file, shared by the app and the
// command line: making one, restoring all of it, or opening it with its
// passphrase and restoring part of it.
//
// The backup file is sealed by the espvault with the key of the passphrase
// (PBKDF2-HMAC-SHA256, 200 000 rounds, AES-256-GCM). The backup's passphrase
// only opens the backup; a partial restore seals the chosen entries with the
// target espvault's own passphrase.
package backup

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
	"time"

	"golang.org/x/crypto/pbkdf2"

	"espcrypt/internal/espcrypt"
)

const (
	Format = "espcrypt-backup"

	SaltLen   = 16
	NonceLen  = 12
	HeaderLen = SaltLen + NonceLen + 4
	TagLen    = 16
	Rounds    = 200_000
	// The firmware refuses a backup that does not fit three times in its free
	// memory with 16 KB to spare; a little more is kept free here, as the free
	// memory moves (Wi-Fi).
	HeapMargin = 20 * 1024
)

type File struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	Chip       string `json:"chip"`
	DeviceID   string `json:"deviceId"`
	Created    string `json:"created"`
	Rev        uint32 `json:"rev"`
	Container  string `json:"container"`
	Passkeys   string `json:"passkeys,omitempty"`
	PasskeyRev uint32 `json:"passkeyRev,omitempty"`
	// Slots, sealed by the espvault with the container key (not readable here).
	Slots     string `json:"slots,omitempty"`
	SlotCount int    `json:"slotCount,omitempty"`
	// Passwords: the password store, chunk by chunk, sealed with the container key.
	Passwords     string `json:"passwords,omitempty"`
	PasswordBytes int    `json:"passwordBytes,omitempty"`
}

func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Make reads a backup from the board: the file's bytes, a file name for it,
// and a note on what it leaves out.
func Make(d *espcrypt.Device) (data []byte, name, note string, err error) {
	st, err := d.Status()
	if err != nil {
		return nil, "", "", err
	}
	if st.LeavesUnlocked() && !st.Unlocked && st.Initialized {
		return nil, "", "", errors.New("unlock the espvault first: a backup can only be made while it is unlocked")
	}
	container, rev, err := d.ExportContainer()
	if err != nil {
		return nil, "", "", err
	}
	f := File{Format: Format, Version: 1, Chip: st.Chip, DeviceID: st.DeviceID,
		Created: time.Now().Format(time.RFC3339), Rev: rev, Container: base64.StdEncoding.EncodeToString(container)}
	if st.Passkey {
		if st.Unlocked {
			f.Passkeys, f.PasskeyRev, err = d.ExportPasskeys()
			if err != nil {
				return nil, "", "", err
			}
		} else {
			note = " (without passkeys: unlock the ESP32 to include them)"
		}
	}
	if st.TOTP {
		switch {
		case !st.Unlocked:
			note += " (without slots: unlock the espvault to include them)"
		default:
			slots, n, err := d.ExportSlots()
			switch {
			case err != nil && strings.Contains(err.Error(), "unknown command"):
				note += " (without slots: update the firmware to include them)"
			case err != nil:
				return nil, "", "", err
			case n > 0:
				f.Slots, f.SlotCount = slots, n
			}
		}
	}
	if st.PasswordStore {
		if !st.Unlocked {
			note += " (without passwords: unlock the espvault to include them)"
		} else if pw, n, err := d.ExportPasswords(); err != nil && !errors.Is(err, espcrypt.ErrNoPasswordStore) {
			return nil, "", "", err
		} else if n > 0 {
			f.Passwords, f.PasswordBytes = pw, n
		}
	}
	data, _ = json.MarshalIndent(f, "", "  ")
	name = "espcrypt-backup-" + strings.ToLower(strings.ReplaceAll(st.Chip, "-", "")) + "-" + time.Now().Format("2006-01-02") + ".espcrypt"
	return data, name, note, nil
}

// Parse reads a backup file and returns it with its sealed container.
func Parse(raw []byte) (*File, []byte, error) {
	var f File
	if json.Unmarshal(raw, &f) != nil || f.Format != Format || f.Container == "" {
		return nil, nil, errors.New("this is not an espvault backup file")
	}
	sealed, err := base64.StdEncoding.DecodeString(f.Container)
	if err != nil || len(sealed) < HeaderLen+TagLen {
		return nil, nil, errors.New("the backup file is damaged")
	}
	return &f, sealed, nil
}

func Key(pass string, salt []byte) []byte {
	return pbkdf2.Key([]byte(pass), salt, Rounds, 32, sha256.New)
}

func Open(sealed, key []byte) ([]byte, error) {
	n := int(binary.LittleEndian.Uint32(sealed[28:32]))
	if n == 0 || HeaderLen+n+TagLen != len(sealed) {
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
	plain, err := gcm.Open(nil, sealed[SaltLen:SaltLen+NonceLen], sealed[HeaderLen:], nil)
	if err != nil {
		return nil, errors.New("wrong passphrase: use the one that was in use when the backup was made")
	}
	return plain, nil
}

func Seal(plain, salt, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, HeaderLen+len(plain)+TagLen)
	out = append(out, salt[:SaltLen]...)
	out = append(out, nonce...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(plain)))
	return gcm.Seal(out, nonce, plain, nil), nil
}

// Describe says what one entry of a backup is: keyfile, ssh, slot or other.
func Describe(raw json.RawMessage) (kind, label string) {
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
	case strings.EqualFold(e.App, "APIKEY"):
		kind = "key"
	case strings.EqualFold(e.App, "SERVER"):
		kind = "server"
	case strings.EqualFold(e.App, "FILE"):
		kind = "files"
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

// Reseal opens the passkeys or slots of a backup (a nonce and AES-256-GCM
// with the container key, and the AAD that says which it is) and seals them
// with another key.
func Reseal(wrapped string, aad string, from, to []byte) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil || len(raw) < NonceLen+TagLen {
		return "", errors.New("the backup file is damaged")
	}
	gcmOf := func(key []byte) (cipher.AEAD, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	src, err := gcmOf(from)
	if err != nil {
		return "", err
	}
	plain, err := src.Open(nil, raw[:NonceLen], raw[NonceLen:], []byte(aad))
	if err != nil {
		return "", errors.New("the passkeys or slots in the backup do not open with its passphrase")
	}
	defer Wipe(plain)
	dst, err := gcmOf(to)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, NonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(dst.Seal(nonce, nonce, plain, []byte(aad))), nil
}

// Budget is what an espvault can take: container bytes and entries.
type Budget struct {
	Bytes      int    `json:"bytes"`
	MaxEntries int    `json:"maxEntries"`
	Passkeys   bool   `json:"passkeys"`
	Slots      bool   `json:"slots"`
	Chip       string `json:"chip"`
	Reason     string `json:"reason"`
	// HasPass: the espvault has a passphrase of its own, which the restore keeps.
	HasPass bool `json:"hasPass"`
	// NoPass: it is used without a passphrase, so there is none to ask for.
	NoPass bool `json:"noPass"`
}

// NoPassphrase opens an espvault that is used without a passphrase, and the
// backups made of it (the same fixed text as in the firmware).
const NoPassphrase = "espvault:no-passphrase:v1"

// BudgetFor says how much of a backup the espvault can take: room in its
// container and the memory to open it (an ESP32-C3 has much less than an S3).
func BudgetFor(st espcrypt.DeviceStatus) Budget {
	b := Budget{Bytes: st.Storage.MaxContainerBytes, MaxEntries: st.Storage.MaxObjects, Passkeys: st.Passkey, Slots: st.TOTP, Chip: st.Chip,
		HasPass: st.Initialized, NoPass: st.NoPassphrase}
	if b.Bytes <= 0 {
		b.Bytes = 96 * 1024
	}
	if b.MaxEntries <= 0 {
		b.MaxEntries = 16
	}
	// With an item store the board does not hold all of it in memory.
	if st.HeapFree > 0 && !st.ItemStore {
		// The memory the board has free now also holds what is on it now
		// while it is unlocked; that goes when the backup replaces it.
		free := st.HeapFree
		if st.Unlocked {
			free += st.Storage.ContainerBytes
		}
		if mem := (free - HeapMargin) / 3; mem < b.Bytes {
			b.Bytes = max(mem, 0)
			b.Reason = "memory"
		}
	}
	return b
}

// TargetKey is the key the espvault's own passphrase gives, and the salt to
// seal with. An espvault with a passphrase: checked against its container
// here, so a wrong one costs no attempt and replaces nothing.
func TargetKey(d *espcrypt.Device, st espcrypt.DeviceStatus, pass, label string) (key, salt []byte, err error) {
	if n := len([]byte(pass)); n < 4 || n > 64 {
		return nil, nil, errors.New("the passphrase of the espvault must be 4 to 64 bytes")
	}
	if st.Initialized {
		if st.LeavesUnlocked() && !st.Unlocked {
			// Its data only leaves it unlocked, so the board checks the
			// passphrase itself (a wrong one counts as a failed attempt).
			if err := d.Unlock(pass); err != nil {
				return nil, nil, fmt.Errorf("%s did not unlock: %w", label, err)
			}
		}
		current, _, err := d.ExportContainer()
		if err != nil {
			return nil, nil, err
		}
		if len(current) < HeaderLen+TagLen {
			return nil, nil, errors.New("could not read what is on the espvault now")
		}
		salt = append([]byte(nil), current[:SaltLen]...)
		key = Key(pass, salt)
		plain, err := Open(current, key)
		if err != nil {
			Wipe(key)
			return nil, nil, fmt.Errorf("that is not the passphrase of %s", label)
		}
		Wipe(plain)
		return key, salt, nil
	}
	salt = make([]byte, SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	return Key(pass, salt), salt, nil
}

func KiB(n int) string { return fmt.Sprintf("%.1f KB", float64(n)/1024) }

// Entry is one entry of an opened backup.
type Entry struct {
	Index int    `json:"index"`
	Kind  string `json:"kind"` // keyfile, ssh, slot, other
	Label string `json:"label"`
	Bytes int    `json:"bytes"`
}

// Opened is a backup opened with its passphrase. Wipe it when done.
type Opened struct {
	File    *File
	Key     []byte
	Entries []json.RawMessage
}

// Decrypt opens a backup with the passphrase that was in use when it was made.
func Decrypt(f *File, sealed []byte, pass string) (*Opened, []Entry, error) {
	if pass == "" {
		pass = NoPassphrase
	}
	key := Key(pass, sealed[:SaltLen])
	plain, err := Open(sealed, key)
	if err != nil {
		Wipe(key)
		return nil, nil, err
	}
	var entries []json.RawMessage
	err = json.Unmarshal(plain, &entries)
	Wipe(plain)
	if err != nil {
		Wipe(key)
		return nil, nil, errors.New("the backup opened, but its contents are not readable")
	}
	out := make([]Entry, len(entries))
	for i, e := range entries {
		kind, label := Describe(e)
		out[i] = Entry{Index: i, Kind: kind, Label: label, Bytes: len(e) + 1}
	}
	return &Opened{File: f, Key: key, Entries: entries}, out, nil
}

func (o *Opened) Wipe() {
	if o == nil {
		return
	}
	Wipe(o.Key)
	for _, e := range o.Entries {
		Wipe(e)
	}
	o.Key, o.Entries = nil, nil
}

// Part is what a partial restore puts on an espvault.
type Part struct {
	Blob          []byte
	Rev           uint32
	Passkeys      string
	Slots         string
	Passwords     string
	PasswordBytes int
}

// Build seals the chosen entries (and the passkeys and slots, if asked) with
// the target espvault's own passphrase.
func (o *Opened) Build(d *espcrypt.Device, st espcrypt.DeviceStatus, label string, indices []int, passkeys, slots bool, targetPass string) (Part, error) {
	if len(indices) == 0 {
		return Part{}, errors.New("choose at least one entry to restore")
	}
	budget := BudgetFor(st)
	if len(indices) > budget.MaxEntries {
		return Part{}, fmt.Errorf("this espvault holds at most %d entries", budget.MaxEntries)
	}
	if st.NoPassphrase {
		targetPass = NoPassphrase
	}
	tkey, tsalt, err := TargetKey(d, st, targetPass, label)
	if err != nil {
		return Part{}, err
	}
	defer Wipe(tkey)
	seen := map[int]bool{}
	part := make([]json.RawMessage, 0, len(indices))
	for _, i := range indices {
		if i < 0 || i >= len(o.Entries) || seen[i] {
			return Part{}, errors.New("the chosen entries do not match the backup")
		}
		seen[i] = true
		part = append(part, o.Entries[i])
	}
	plain, err := json.Marshal(part)
	if err != nil {
		return Part{}, err
	}
	blob, err := Seal(plain, tsalt, tkey)
	Wipe(plain)
	if err != nil {
		return Part{}, err
	}
	if len(blob) > budget.Bytes {
		return Part{}, fmt.Errorf("this selection takes %s; this espvault has room for %s", KiB(len(blob)), KiB(budget.Bytes))
	}
	p := Part{Blob: blob, Rev: o.File.Rev + 1}
	if passkeys && o.File.Passkeys != "" && st.Passkey {
		if p.Passkeys, err = Reseal(o.File.Passkeys, "PKS1", o.Key, tkey); err != nil {
			return Part{}, err
		}
	}
	if slots && o.File.Slots != "" && st.TOTP {
		if p.Slots, err = Reseal(o.File.Slots, "SLT1", o.Key, tkey); err != nil {
			return Part{}, err
		}
	}
	if slots && o.File.Passwords != "" && st.PasswordStore {
		if p.Passwords, err = ResealPasswords(o.File.Passwords, o.Key, tkey); err != nil {
			return Part{}, err
		}
		p.PasswordBytes = o.File.PasswordBytes
	}
	return p, nil
}
