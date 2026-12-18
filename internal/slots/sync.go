package slots

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"espcrypt/internal/backup"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/pwdb"
)

// SyncState is what the mirror remembers about the codes and passwords of its
// two boards. They are kept outside the passphrase container, so a container
// sync leaves them out. Only change counters are saved, never anything made
// from the secrets.
type SyncState struct {
	// Pending: copy from this side ("main" or "backup") whatever changed.
	Pending string `json:"pending,omitempty"`
	// Synced: both held the same at Main and Backup, the counters of then.
	Synced bool   `json:"synced,omitempty"`
	Counts bool   `json:"counts,omitempty"` // the firmware of both had counters
	Main   uint32 `json:"main,omitempty"`
	Backup uint32 `json:"backup,omitempty"`
}

// Swapped is s with main and backup the other way round.
func (s SyncState) Swapped() SyncState {
	s.Main, s.Backup = s.Backup, s.Main
	switch s.Pending {
	case "main":
		s.Pending = "backup"
	case "backup":
		s.Pending = "main"
	}
	return s
}

// Counted tells whether the firmware of both boards reports changes to the
// codes (espcrypt 0.1.50 and newer).
func Counted(m, b espcrypt.DeviceStatus) bool { return m.SlotRev != nil && b.SlotRev != nil }

func Holds(s espcrypt.DeviceStatus) bool { return s.TOTP || s.PasswordStore }

// Side says which board has newer codes: "" in sync (or one of them cannot
// hold codes), "main", "backup", or "both" when that has to be found out by
// comparing them.
func (s SyncState) Side(m, b espcrypt.DeviceStatus) string {
	if !Holds(m) || !Holds(b) {
		return ""
	}
	if s.Pending != "" {
		return s.Pending
	}
	if !s.Synced {
		return "both"
	}
	if !Counted(m, b) {
		return ""
	}
	if !s.Counts {
		return "both"
	}
	mc, bc := *m.SlotRev != s.Main, *b.SlotRev != s.Backup
	switch {
	case mc && bc:
		return "both"
	case mc:
		return "main"
	case bc:
		return "backup"
	}
	return ""
}

// SyncBoard is one side of a sync.
type SyncBoard struct {
	Name string
	Dev  *espcrypt.Device
}

// ConflictError: no side can be copied without losing a code of the other.
type ConflictError struct{ Text string }

func (e ConflictError) Error() string { return e.Text }

// Sync makes the codes of both boards the same. Both must be unlocked and hold
// the same container: the board seals the codes with its key. side is what
// Side gave; with "both" the two lists are compared and joined. It returns the
// new state and what was done ("" when they were the same already). What is
// replaced is saved in dir first.
func Sync(m, b SyncBoard, s SyncState, side, dir string) (SyncState, string, error) {
	mst, err := m.Dev.Status()
	if err != nil {
		return s, "", err
	}
	bst, err := b.Dev.Status()
	if err != nil {
		return s, "", err
	}
	done := ""
	var ml, bl []espcrypt.SlotEntry
	if mst.TOTP && bst.TOTP {
		if ml, err = m.Dev.ListSlots(); err != nil {
			return s, "", syncErr("reading the codes of", m.Name, err)
		}
		if bl, err = b.Dev.ListSlots(); err != nil {
			return s, "", syncErr("reading the codes of", b.Name, err)
		}
	}
	if mst.TOTP && bst.TOTP && !sameSlots(ml, bl) {
		src, dst, old := m, b, bl
		switch {
		case side == "backup", side == "both" && len(missingSlots(ml, bl)) == 0:
			src, dst, old = b, m, ml
		case side == "both":
			extra := missingSlots(bl, ml)
			if text := clash(m.Name, b.Name, ml, extra); text != "" {
				return s, "", ConflictError{text}
			}
			for _, e := range extra {
				data, err := base64.StdEncoding.DecodeString(e.Data)
				if err != nil {
					return s, "", fmt.Errorf("the code %q on %s cannot be read", e.Label, b.Name)
				}
				_, err = m.Dev.WriteSlot(0, e.Label, data)
				Wipe(data)
				if err != nil {
					return s, "", syncErr("writing the codes of", m.Name, err)
				}
			}
		}
		if len(old) > 0 {
			if _, err := backup.SaveBeforeSync(dst.Dev, dir); err != nil {
				return s, "", fmt.Errorf("could not keep a copy of %s before syncing its codes: %w", dst.Name, err)
			}
		}
		data, n, err := src.Dev.ExportSlots()
		if err != nil {
			return s, "", syncErr("reading the codes of", src.Name, err)
		}
		if err := dst.Dev.ImportSlots(data); err != nil {
			return s, "", syncErr("writing the codes of", dst.Name, err)
		}
		done = fmt.Sprintf("%d codes copied from %s to %s", n, src.Name, dst.Name)
	}
	if mst.PasswordStore && bst.PasswordStore {
		text, err := syncPasswords(m, b, side, dir)
		if err != nil {
			return s, done, err
		}
		if text != "" {
			if done != "" {
				done += "; "
			}
			done += text
		}
	}
	ms, err := m.Dev.Status()
	if err != nil {
		return s, "", err
	}
	bs, err := b.Dev.Status()
	if err != nil {
		return s, "", err
	}
	out := SyncState{Synced: true}
	if Counted(ms, bs) {
		out.Counts, out.Main, out.Backup = true, *ms.SlotRev, *bs.SlotRev
	}
	return out, done, nil
}

func syncErr(what, name string, err error) error {
	if errors.Is(err, espcrypt.ErrNoSlotStore) || strings.Contains(err.Error(), "unknown command") {
		return fmt.Errorf("update the firmware of %s to sync its codes", name)
	}
	return fmt.Errorf("%s %s: %w", what, name, err)
}

func slotKey(e espcrypt.SlotEntry) string { return e.Label + "\x00" + e.Data }

// missingSlots lists the entries of a that b does not have.
func missingSlots(a, b []espcrypt.SlotEntry) []espcrypt.SlotEntry {
	have := map[string]bool{}
	for _, e := range b {
		have[slotKey(e)] = true
	}
	var out []espcrypt.SlotEntry
	for _, e := range a {
		if !have[slotKey(e)] {
			out = append(out, e)
		}
	}
	return out
}

func sameSlots(a, b []espcrypt.SlotEntry) bool {
	return len(a) == len(b) && len(missingSlots(a, b)) == 0 && len(missingSlots(b, a)) == 0
}

// bootPattern is how BOOT types a slot, or "" when it cannot be read.
func bootPattern(e espcrypt.SlotEntry) string {
	data, err := base64.StdEncoding.DecodeString(e.Data)
	if err != nil {
		return ""
	}
	defer Wipe(data)
	var r Record
	if json.Unmarshal(data, &r) != nil || r.BootPresses == 0 {
		return ""
	}
	return fmt.Sprintf("%d/%d", r.BootPresses, r.BootHoldMS)
}

// clash says why extra (on backup) cannot simply be added to what main has.
func clash(mainName, backupName string, main, extra []espcrypt.SlotEntry) string {
	if len(main)+len(extra) > Max {
		return fmt.Sprintf("%s and %s hold different codes, and together more than the %d that fit.", mainName, backupName, Max)
	}
	for _, e := range extra {
		for _, o := range main {
			if strings.EqualFold(e.Label, o.Label) {
				return fmt.Sprintf("The code %q is not the same on %s and %s.", e.Label, mainName, backupName)
			}
			if p := bootPattern(e); p != "" && p == bootPattern(o) {
				return fmt.Sprintf("%q on %s and %q on %s use the same BOOT pattern.", e.Label, backupName, o.Label, mainName)
			}
		}
	}
	return ""
}

func fingerprint(a pwdb.Account) string {
	parts := []string{a.Title, a.Username, a.Email, a.Password, a.Notes, a.Folder, strings.Join(a.URLs, "\x01")}
	if a.TOTP != nil {
		parts = append(parts, fmt.Sprintf("%s/%s/%d/%d", a.TOTP.Secret, a.TOTP.Algorithm, a.TOTP.Digits, a.TOTP.Period))
	}
	for _, f := range a.Fields {
		parts = append(parts, f.Name+"="+f.Value)
	}
	return strings.Join(parts, "\x00")
}

func fingerprints(db *pwdb.DB) []string {
	out := make([]string, len(db.Accounts))
	for i, a := range db.Accounts {
		out[i] = fingerprint(a)
	}
	sort.Strings(out)
	return out
}

func samePasswords(a, b *pwdb.DB) bool {
	x, y := fingerprints(a), fingerprints(b)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func syncPasswords(m, b SyncBoard, side, dir string) (string, error) {
	mdb, err := pwdb.Load(m.Dev)
	if err != nil {
		return "", syncErr("reading the passwords of", m.Name, err)
	}
	bdb, err := pwdb.Load(b.Dev)
	if err != nil {
		return "", syncErr("reading the passwords of", b.Name, err)
	}
	if samePasswords(mdb, bdb) {
		return "", nil
	}
	now := time.Now().Unix()
	write := func(dst SyncBoard, db *pwdb.DB, had int) error {
		if had > 0 {
			if _, err := backup.SaveBeforeSync(dst.Dev, dir); err != nil {
				return fmt.Errorf("could not keep a copy of %s before syncing its passwords: %w", dst.Name, err)
			}
		}
		if err := pwdb.Save(dst.Dev, db); err != nil {
			return syncErr("writing the passwords of", dst.Name, err)
		}
		return nil
	}
	switch side {
	case "main":
		if err := write(b, mdb, len(bdb.Accounts)); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d passwords copied from %s to %s", len(mdb.Accounts), m.Name, b.Name), nil
	case "backup":
		if err := write(m, bdb, len(mdb.Accounts)); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d passwords copied from %s to %s", len(bdb.Accounts), b.Name, m.Name), nil
	}
	merged := &pwdb.DB{NextID: mdb.NextID, Accounts: append([]pwdb.Account(nil), mdb.Accounts...)}
	for _, a := range bdb.Accounts {
		merged.Merge(a, now)
	}
	if !samePasswords(merged, mdb) {
		if err := write(m, merged, len(mdb.Accounts)); err != nil {
			return "", err
		}
	}
	if !samePasswords(merged, bdb) {
		if err := write(b, merged, len(bdb.Accounts)); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%d passwords joined on %s and %s", len(merged.Accounts), m.Name, b.Name), nil
}
