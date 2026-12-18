package backup

// Safety for mirror syncs: a sync replaces all data on one board with the
// other's. Before it does, keep what it replaces, and do not replace on its
// own what only that board holds.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"espcrypt/internal/espcrypt"
)

// KeepBeforeSync: safety copies kept per board.
const KeepBeforeSync = 30

// SafetyDir is where the copies go, next to the app's settings.
func SafetyDir(configDir string) string { return filepath.Join(configDir, "mirror-backups") }

// SaveBeforeSync writes the data on d (sealed with its passphrase, as it is
// on the board) to a backup file in dir, which the Backup page can restore.
// It returns the file, or "" when the board holds nothing yet.
func SaveBeforeSync(d *espcrypt.Device, dir string) (string, error) {
	st, err := d.Status()
	if err != nil {
		return "", err
	}
	if !st.StorageReady {
		return "", nil
	}
	if st.Sealed() && !st.Unlocked && st.Initialized {
		return "", errors.New("unlock it first: it keeps its data sealed with its chip, so its data can only be saved while it is unlocked")
	}
	container, rev, err := d.ExportContainer()
	if err != nil {
		return "", err
	}
	if len(container) == 0 {
		return "", nil
	}
	f := File{Format: Format, Version: 1, Chip: st.Chip, DeviceID: st.DeviceID,
		Created: time.Now().Format(time.RFC3339), Rev: rev, Container: base64.StdEncoding.EncodeToString(container)}
	// Sealed by the board as well; it only gives these while it is unlocked.
	if st.Unlocked {
		if st.Passkey {
			if pk, pkRev, err := d.ExportPasskeys(); err == nil {
				f.Passkeys, f.PasskeyRev = pk, pkRev
			}
		}
		if st.TOTP {
			slots, n, err := d.ExportSlots()
			switch {
			case err != nil && !strings.Contains(err.Error(), "unknown command"):
				return "", err
			case err == nil && n > 0:
				f.Slots, f.SlotCount = slots, n
			}
		}
	}
	if st.Unlocked && st.PasswordStore {
		if pw, n, err := d.ExportPasswords(); err == nil && n > 0 {
			f.Passwords, f.PasswordBytes = pw, n
		}
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	prefix := "before-sync-" + strings.ToUpper(st.DeviceID) + "-"
	path := filepath.Join(dir, prefix+time.Now().Format("2006-01-02-150405")+".espcrypt")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	if old, _ := filepath.Glob(filepath.Join(dir, prefix+"*.espcrypt")); len(old) > KeepBeforeSync {
		sort.Strings(old)
		for _, p := range old[:len(old)-KeepBeforeSync] {
			_ = os.Remove(p)
		}
	}
	return path, nil
}

// OnlyOn lists the keyfiles, keys and other objects dst holds that src does
// not (same number and name), when both boards are unlocked and can say.
// A sync from src would delete them: a keyfile made on dst may be the only
// copy, and a vault without its keyfile cannot be opened.
func OnlyOn(dst, src *espcrypt.Device) []string {
	d, err1 := dst.ListDataObjects()
	s, err2 := src.ListDataObjects()
	if err1 != nil || err2 != nil {
		return nil
	}
	have := map[string]bool{}
	for _, o := range s {
		if o != nil {
			have[fmt.Sprintf("%d|%s", o.ID, o.Label)] = true
		}
	}
	var out []string
	for _, o := range d {
		if o != nil && !have[fmt.Sprintf("%d|%s", o.ID, o.Label)] {
			out = append(out, fmt.Sprintf("%q (#%d)", o.Label, o.ID))
		}
	}
	sort.Strings(out)
	return out
}
